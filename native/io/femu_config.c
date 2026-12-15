#include "femu_auth_signin_config.h"
#include "femu_auth_password_policy.h"
#include "femu_auth_totp.h"
#include "femu_firestore_location.h"
#include "femu_auth_quota.h"
#include "femu_auth_blocking.h"
#include "femu_auth_overrides.h"
#include "femu_config.h"

/* The bundled lookup uses C strings, so the complete byte sequence must fit and contain no NUL. */
static inline bool femu_config_zone_input(_array const uint8_t *text, size_t len)
  _requires(text._length == len)
  _ensures(return ==> len > 0 && len < 64)
{
  if (len == 0U || len >= 64U) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(text._length == len && i <= len)
  {
    if (text[i] == 0U) return false;
    i = i + 1U;
  }
  return true;
}

bool femu_config_release_number(_array const uint8_t *text, size_t len)
  _requires(text._length == len)
  _ensures(len < 5 ==> !return)
{
  if (len < 5U) return false;
  size_t i = 0U;
  uint32_t dots = 0U;
  bool has_digit = false;
  bool leading_zero = false;
  while (i < len)
    _invariant(text._length == len && i <= len && dots <= 2)
  {
    uint8_t ch = text[i];
    if (ch == 46U) {
      if (!has_digit || dots == 2U) return false;
      dots = dots + 1U;
      has_digit = false;
    } else {
      if (ch < 48U || ch > 57U || (has_digit && leading_zero)) return false;
      if (!has_digit) leading_zero = ch == 48U;
      has_digit = true;
    }
    i = i + 1U;
  }
  return dots == 2U && has_digit;
}

/* The pending buffer contains consecutive NUL-terminated notes. */
static inline size_t femu_config_note_next(_array const uint8_t *bytes, size_t len, size_t start)
  _requires(bytes._length == len && start < len)
  _ensures(start < return && return <= len)
{
  size_t at = start;
  while (at < len)
    _invariant(bytes._length == len && start <= at && at <= len)
  {
    uint8_t byte = bytes[at];
    at = at + 1U;
    if (byte == 0U) return at;
  }
  return len;
}

/* Reject an invalid catch-up mode before reporting an unsupported or unknown clock. */
static inline uint8_t femu_config_scheduler_refusal(bool catch_up_ok, bool virtual_clock, bool wall_clock)
  _ensures((return == 0) == (catch_up_ok && virtual_clock))
  _ensures((return == 1) == !catch_up_ok)
  _ensures((return == 2) == (catch_up_ok && !virtual_clock && wall_clock))
  _ensures((return == 3) == (catch_up_ok && !virtual_clock && !wall_clock))
{
  if (!catch_up_ok) return 1U;
  if (virtual_clock) return 0U;
  if (wall_clock) return 2U;
  return 3U;
}

#ifndef C2PULSE

#include <errno.h>
#include <sys/stat.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_tzdb_bundle.h"
#include "femu_appcheck.h"
#include "femu_appcheck_fields.h"
#include "femu_appcheck_text.h"
#include "femu_appcheck_metadata_pal.h"
#include "femu_ps_error.h"
#include "femu_config_number.h"
#include "femu_events_config.h"
#include "femu_crypto.h"
#include "femu_services.h"
#include "femu_json.h"
#include "femu_ps_name.h"
#include "femu_storage_config.h"

/* Reference `crates/fireemu/src/config.rs`: `KNOWN_TOP_LEVEL` (4834), `DAEMON_KEYS` (2819), `FUNCTIONS_KEYS` (2873),
 * `AUTH_KEYS` (2889), `inspect_json` (6411-7200, the reading order kept here), `parse_daemon` (5404),
 * `parse_app_check` (6199); the other sections' keys are those of `spec/config/fireemu.schema.json`. Messages are the
 * reference's (`fireemu capabilities --config`, 0.79.0) except where this build says what it does not implement. */

/* --- Messages --- */

typedef struct {
  femu_config_t *cfg;
  char *err;
  size_t err_cap;
  femu_config_note_fn_t note;
  void *note_ctx;
  femu_ps_buf_t *detail;
  bool inspection;
} cfg_ctx_t;

static bool cfg_fail(cfg_ctx_t *c, const char *fmt, ...) {
  if (c->err != NULL && c->err_cap > 0U) {
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(c->err, c->err_cap, fmt, ap);
    va_end(ap);
  }
  return false;
}

/* Rust's CLI escapes controls and format characters but leaves quotes and backslashes alone. */
static void cfg_diagnostic_text(femu_ps_buf_t *out, femu_slice_t text) {
  size_t start = 0U;
  for (size_t at = 0U; at < text.len;) {
    size_t step;
    uint32_t scalar = femu_ps_utf8_scalar_at(text.ptr, text.len, at, &step);
    if (step == 0U) {
      /* JSON strings are valid UTF-8. Preserve undecodable file name bytes. */
      ++at;
      continue;
    }
    if (femu_appcheck_escape_scalar(scalar)) {
      femu_ps_buf_bytes(out, text.ptr + start, at - start);
      if (scalar == 0U) femu_ps_buf_str(out, "\\0");
      else if (scalar == '\n') femu_ps_buf_str(out, "\\n");
      else if (scalar == '\r') femu_ps_buf_str(out, "\\r");
      else if (scalar == '\t') femu_ps_buf_str(out, "\\t");
      else {
        char escape[16];
        (void)snprintf(escape, sizeof(escape), "\\u{%x}", (unsigned)scalar);
        femu_ps_buf_str(out, escape);
      }
      start = at + step;
    }
    at += step;
  }
  if (start < text.len) femu_ps_buf_bytes(out, text.ptr + start, text.len - start);
}

/* Keep the caller's bounded C-string API. CLI diagnostics have a separate, growable destination. */
static bool cfg_fail_text(cfg_ctx_t *c, const char *prefix, femu_slice_t text, const char *suffix) {
  if (c->detail == NULL) return cfg_fail(c, "%s%.*s%s", prefix, (int)text.len, (const char *)text.ptr, suffix);
  femu_ps_buf_str(c->detail, prefix);
  cfg_diagnostic_text(c->detail, text);
  femu_ps_buf_str(c->detail, suffix);
  return false;
}

static void cfg_note(cfg_ctx_t *c, const char *fmt, ...) {
  if (c->note == NULL) return;
  char text[512];
  va_list ap;
  va_start(ap, fmt);
  (void)vsnprintf(text, sizeof(text), fmt, ap);
  va_end(ap);
  c->note(c->note_ctx, text);
}

static void cfg_note_ignored(cfg_ctx_t *c, const char *section, femu_slice_t key) {
  cfg_note(c, "%s%s%.*s is not implemented by femu_cli and is ignored", section, section[0] != '\0' ? "." : "",
           (int)key.len, (const char *)key.ptr);
}

/* How the reference's shape check names a JSON value's kind (`found a string`). */
static const char *kind_phrase(const femu_json_val_t *v) {
  switch (v->kind) {
    case FEMU_JSON_NULL:
      return "null";
    case FEMU_JSON_BOOL:
      return "a boolean";
    case FEMU_JSON_INT64:
    case FEMU_JSON_UINT64:
      return "an integer";
    case FEMU_JSON_DOUBLE:
      return "a number";
    case FEMU_JSON_STRING:
      return "a string";
    case FEMU_JSON_ARRAY:
      return "an array";
    case FEMU_JSON_OBJECT:
      break;
  }
  return "an object";
}

/* Text quoted as Rust's `{:?}` quotes a string: `"`, `\`, NUL, tab, newline and carriage return escaped, any other
 * control character as `\u{..}`. Truncated to `cap`. */
static void debug_quote(femu_slice_t s, char *out, size_t cap) {
  size_t n = 0U;
  if (cap < 3U) {
    if (cap > 0U) out[0] = '\0';
    return;
  }
  out[n++] = '"';
  for (size_t i = 0U; i < s.len; i++) {
    char esc[12];
    uint8_t ch = s.ptr[i];
    if (ch == '"') {
      strcpy(esc, "\\\"");
    } else if (ch == '\\') {
      strcpy(esc, "\\\\");
    } else if (ch == 0U) {
      strcpy(esc, "\\0");
    } else if (ch == '\t') {
      strcpy(esc, "\\t");
    } else if (ch == '\n') {
      strcpy(esc, "\\n");
    } else if (ch == '\r') {
      strcpy(esc, "\\r");
    } else if (ch < 0x20U || ch == 0x7FU) {
      (void)snprintf(esc, sizeof(esc), "\\u{%x}", (unsigned)ch);
    } else {
      esc[0] = (char)ch;
      esc[1] = '\0';
    }
    size_t k = strlen(esc);
    if (n + k + 2U > cap) break;
    memcpy(out + n, esc, k);
    n += k;
  }
  out[n++] = '"';
  out[n] = '\0';
}

/* --- Key sets --- */

static bool key_in(femu_slice_t key, const char *const *set, size_t count) {
  for (size_t i = 0U; i < count; i++) {
    if (femu_slice_eq(key, femu_slice_from_cstr(set[i]))) return true;
  }
  return false;
}

#define COUNT_OF(a) (sizeof(a) / sizeof((a)[0]))

static const char *const k_top_level[] = {
    "$schema", "schemaVersion", "firebaseJson", "profile", "productionExact", "bind", "network", "projects",
    "limits", "firestore", "rules", "auth", "appCheck", "storage", "events", "pubsub", "database", "hosting",
    "eventarc", "scheduler", "functions", "remoteConfig", "trace", "daemon"};
static const char *const k_daemon_keys[] = {
    "firestorePort", "storagePort", "httpPort", "functionsPort", "hostingPort", "eventarcPort", "tasksPort",
    "pubsubPort", "databasePort", "hubPort", "uiPort", "loggingPort", "clockStart", "clock", "callerTimes", "seed",
    "authProject", "authProjectNumbers"};
static const char *const k_functions_keys[] = {
    "manifest", "source", "runner", "maxGlobalConcurrency", "unservedTriggers", "isolation", "authBlockingToken",
    "taskNameReuse", "taskDispatchDeadlineSeconds", "taskRetryDefaults", "taskRetryBackoff", "clock"};
static const char *const k_auth_keys[] = {
    "enabled", "apiKeys", "requireClientApiKey", "projectIssuer", "idTokenSigning", "customTokenSigners",
    "allowUnsignedCustomTokens", "allowUnsignedIdTokens", "idpSigners", "idpAssertions", "providers", "totp", "mfa",
    "authorizedDomains", "multiTenant", "tenants", "tenantIdFormat", "secretMaterialization",
    "forwardInboundCredentials", "improvedEmailPrivacy", "logActionCodes", "passwordPolicy",
    "passwordPolicyOverrides", "signIn", "client", "configOverrides", "blockingFunctions", "quota",
    "quotaSimulation"};
static const char *const k_firestore_keys[] = {
    "apiMode", "databaseCreateTime", "deletedDatabaseIdCooldownSeconds", "edition", "enforceLimits", "explain",
    "history", "indexFile", "listenStreamLifetime", "location", "missingIndexes", "pipeline", "rules",
    "textIndexDefinitionFile", "textSearch", "ttlSweepIntervalSeconds"};
static const char *const k_storage_keys[] = {
    "buckets", "bufferedBodyBudgetBytes", "cors", "defaultBucket", "maxObjectBytes", "maxStoredBytes", "mode",
    "objectNameNormalization", "persistence", "publicBuckets", "rules", "signedUrlKeys", "spillObjectBytes",
    "undeclaredBuckets"};
static const char *const k_rules_keys[] = {"compiledSize", "denialLog", "diagnostics", "executionMode",
                                           "runtimeBudgets", "source", "staticLimitChecks"};
static const char *const k_appcheck_keys[] = {"enabled", "tokenSigning", "tokenTtlSeconds", "apps",
                                              "services", "debugTokens", "storageServerRequests"};

/* Sections this build reads nothing from: each key the reference knows is noted, any other refused. */
typedef struct {
  const char *name;
  const char *const *keys;
  size_t count;
} cfg_section_t;

static const char *const k_network_keys[] = {"allowNonLoopbackHosts", "allowedHosts"};
static const char *const k_projects_keys[] = {"requireDemoPrefix", "unknownProjects"};
static const char *const k_limits_keys[] = {"catalog", "enforcement", "firestorePlan", "perLimitWarningThresholds",
                                            "queryCatalog", "quotaAccounting", "rulesCatalog", "warningThresholds",
                                            "warningsAsErrors"};
static const char *const k_trace_keys[] = {"canonical", "enabled"};
static const char *const k_events_keys[] = {"delivery", "maxAttempts"};
static const char *const k_scheduler_keys[] = {"catchUp", "clock", "defaultTimeZone", "maxCatchUpRuns", "overlap"};
static const char *const k_eventarc_keys[] = {"authentication", "oauthCredentials"};
static const char *const k_pubsub_keys[] = {"pushMinimumRedeliveryIntervalMillis", "projectNumbers", "authentication",
                                            "deadLetterAuthorization", "restNegativeCache"};
static const char *const k_pubsub_authentication_keys[] = {"localBearerToken"};
static const char *const k_hosting_keys[] = {"cacheControl", "clientCountry"};
static const char *const k_remote_config_keys[] = {"updateUser"};

/* In the reference's reading order around the sections this build reads. */
static const cfg_section_t k_sections_after_database[] = {
    {"trace", k_trace_keys, COUNT_OF(k_trace_keys)},
};

static const femu_json_val_t *member(const femu_json_val_t *obj, const char *name) {
  return femu_json_object_get(obj, femu_slice_from_cstr(name));
}

static bool text_keys(const femu_json_val_t *v, const char *const *keys, size_t n) {
  if (!v || v->kind != FEMU_JSON_OBJECT) return false;
  for (size_t i = 0; i < v->u.object_val.count; i++)
    if (!key_in(v->u.object_val.members[i].key, keys, n)) return false;
  return true;
}

static bool text_choice(const femu_json_val_t *v, const char *const *choices, size_t n) {
  return !v || (v->kind == FEMU_JSON_STRING && key_in(v->u.str_val, choices, n));
}

#define TEXT_ARGS(...) (const char *const[]){__VA_ARGS__}, (sizeof((const char *const[]){__VA_ARGS__}) / sizeof(char *))

static bool text_alpha(uint8_t c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

static bool text_language(femu_slice_t tag) {
  if (!tag.len || femu_slice_eq(tag, femu_slice_from_cstr("auto"))) return true;
  size_t start = 0;
  for (size_t i = 0; i <= tag.len; i++) {
    if (i == tag.len || tag.ptr[i] == '-') {
      size_t n = i - start;
      if (start ? (!n || n > 8) : (n < 2 || n > 3)) return false;
      start = i + 1;
    } else if (!text_alpha(tag.ptr[i]) && !(start && tag.ptr[i] >= '0' && tag.ptr[i] <= '9')) return false;
  }
  return true;
}

typedef struct { femu_slice_t scope, id; } text_identity_t;

static bool text_identity(const femu_json_val_t *name, text_identity_t *out) {
  if (!name || name->kind != FEMU_JSON_STRING) return false;
  static const char *const labels[] = {"projects", "databases", "collectionGroups", "indexes"};
  femu_slice_t path = name->u.str_val, parts[8];
  size_t start = 0, count = 0;
  for (size_t i = 0; i <= path.len; i++) {
    if (i != path.len && path.ptr[i] != '/') continue;
    if (count == 8 || i == start) return false;
    parts[count++] = femu_slice_from_bytes(path.ptr + start, i - start);
    start = i + 1;
  }
  if (count != 8) return false;
  for (size_t i = 0; i < 4; i++)
    if (!femu_slice_eq(parts[2*i], femu_slice_from_cstr(labels[i]))) return false;
  if (!femu_services_valid_project_database(parts[1], parts[3]) ||
      femu_firestore_validate_id(parts[5]) != FEMU_PATH_OK || parts[7].len > 128) return false;
  for (size_t i = 0; i < parts[7].len; i++) {
    uint8_t c = parts[7].ptr[i];
    if (!text_alpha(c) && !(c >= '0' && c <= '9') && c != '-' && c != '_') return false;
  }
  out->scope = femu_slice_from_bytes(path.ptr, (size_t)(parts[4].ptr - path.ptr));
  out->id = parts[7];
  return true;
}

static const char *text_definition(const femu_json_val_t *entry, femu_arena_t *arena, text_identity_t *identity) {
  const femu_json_val_t *idx = member(entry, "index"), *local = member(entry, "xFirebaseTestd");
  if (idx && !text_keys(entry, TEXT_ARGS("index", "xFirebaseTestd"))) return "invalid text index entry";
  if (!idx) idx = entry;
  if (!text_keys(idx, TEXT_ARGS("name", "queryScope", "apiScope", "fields", "searchIndexOptions")))
    return "unsupported text index property";
  const femu_json_val_t *name = member(idx, "name");
  if (!name || name->kind != FEMU_JSON_STRING) return "index.name is required";
  if (!text_identity(name, identity)) return "invalid index.name";
  if (!text_choice(member(idx, "queryScope"), TEXT_ARGS("COLLECTION", "COLLECTION_GROUP"))) return "unsupported queryScope";
  if (!text_choice(member(idx, "apiScope"), TEXT_ARGS("ANY_API", "DATASTORE_MODE_API", "MONGODB_COMPATIBLE_API"))) return "unsupported apiScope";
  const femu_json_val_t *fields = member(idx, "fields");
  femu_slice_t paths[25];
  if (!fields || fields->kind != FEMU_JSON_ARRAY || !fields->u.array_val.count || fields->u.array_val.count > COUNT_OF(paths))
    return "index.fields must contain 1 to 25 fields";
  for (size_t i = 0; i < fields->u.array_val.count; i++) {
    const femu_json_val_t *field = &fields->u.array_val.items[i], *path = member(field, "fieldPath");
    if (!text_keys(field, TEXT_ARGS("fieldPath", "searchConfig")) || !path || path->kind != FEMU_JSON_STRING ||
        !femu_services_canonical_field_path(path->u.str_val, arena, &paths[i])) return "invalid fieldPath";
    for (size_t j = 0; j < i; j++) if (femu_slice_eq(paths[i], paths[j])) return "duplicate fieldPath";
    const femu_json_val_t *config = member(field, "searchConfig"), *text = member(config, "textSpec");
    const femu_json_val_t *specs = member(text, "indexSpecs");
    if (!text_keys(config, TEXT_ARGS("textSpec")) || !text_keys(text, TEXT_ARGS("indexSpecs")) ||
        !specs || specs->kind != FEMU_JSON_ARRAY || specs->u.array_val.count != 1) return "exactly one indexSpec is supported";
    const femu_json_val_t *spec = specs->u.array_val.items;
    if (!text_keys(spec, TEXT_ARGS("indexType", "matchType")) ||
        !text_choice(member(spec, "indexType"), TEXT_ARGS("TOKENIZED")) ||
        !text_choice(member(spec, "matchType"), TEXT_ARGS("MATCH_GLOBALLY"))) return "unsupported text indexSpec";
  }
  const femu_json_val_t *options = member(idx, "searchIndexOptions");
  const femu_json_val_t *lang = member(options, "textLanguage"), *override = member(options, "textLanguageOverrideFieldPath");
  if (options && !text_keys(options, TEXT_ARGS("textLanguage", "textLanguageOverrideFieldPath"))) return "invalid searchIndexOptions";
  if (lang && (lang->kind != FEMU_JSON_STRING || !text_language(lang->u.str_val))) return "invalid textLanguage";
  femu_slice_t canonical;
  if (override && (override->kind != FEMU_JSON_STRING || (override->u.str_val.len &&
      !femu_services_canonical_field_path(override->u.str_val, arena, &canonical)))) return "invalid textLanguageOverrideFieldPath";
  if (local && (!text_keys(local, TEXT_ARGS("state", "buildPolicy", "languageOverride")) ||
      !text_choice(member(local, "state"), TEXT_ARGS("READY", "CREATING", "NEEDS_REPAIR")) ||
      !text_choice(member(local, "buildPolicy"), TEXT_ARGS("synchronous", "manual", "validation-only")) ||
      (!override && !text_choice(member(local, "languageOverride"), TEXT_ARGS("implicit", "disabled")))))
    return "invalid xFirebaseTestd options";
  return NULL;
}
#undef TEXT_ARGS

const char *femu_config_text_indexes(femu_slice_t json, femu_arena_t *arena, const femu_json_val_t **out) {
  femu_json_val_t root;
  *out = NULL;
  if (femu_json_parse(json, arena, &root) != FEMU_JSON_OK) return "invalid JSON";
  const femu_json_val_t *version = member(&root, "schemaVersion"), *entries = member(&root, "indexes");
  if (!version || version->kind != FEMU_JSON_INT64 || version->u.int64_val != 1) return "schemaVersion 1 is required";
  if (!entries || entries->kind != FEMU_JSON_ARRAY) return "indexes must be an array";
  size_t count = entries->u.array_val.count;
  text_identity_t *ids = femu_arena_calloc(arena, count, sizeof(*ids));
  if (count && !ids) return "out of memory";
  for (size_t i = 0; i < count; i++) {
    const char *why = text_definition(&entries->u.array_val.items[i], arena, &ids[i]);
    if (why) {
      int need = snprintf(NULL, 0, "indexes[%zu]: %s", i, why);
      char *msg = need > 0 ? femu_arena_alloc(arena, (size_t)need + 1U) : NULL;
      if (msg) {
        snprintf(msg, (size_t)need + 1U, "indexes[%zu]: %s", i, why);
        return msg;
      }
      return why;
    }
    size_t in_database = 1;
    for (size_t j = 0; j < i; j++) {
      if (!femu_slice_eq(ids[i].scope, ids[j].scope)) continue;
      if (femu_slice_eq(ids[i].id, ids[j].id)) return "duplicate text index id";
      if (++in_database > 200) return "more than 200 text indexes";
    }
  }
  *out = entries;
  return NULL;
}

const char *femu_config_load_text_indexes(const femu_config_t *cfg, femu_arena_t *arena, const femu_json_val_t **out,
                                          char *detail, size_t capacity) {
  if (!cfg->profile.firestore_enterprise) return "text indexes need firestore.edition = enterprise";
  const char *path = cfg->firestore_text_index_file;
  struct stat st;
  if (stat(path, &st) == 0) {
    if (!S_ISREG(st.st_mode)) return "not a regular file";
    FILE *file = fopen(path, "rb");
    if (file) {
      const size_t limit = 1048576U;
      size_t cap = st.st_size >= 0 && (uint64_t)st.st_size < limit ? (size_t)st.st_size + 1 : limit + 1;
      uint8_t *buf = femu_arena_alloc(arena, cap);
      size_t n = buf ? fread(buf, 1, cap, file) : 0;
      bool failed = ferror(file);
      fclose(file);
      if (!buf) return "out of memory";
      if (failed || n == cap) return "cannot read complete text index file within 1 MiB";
      return femu_config_text_indexes(femu_slice_from_bytes(buf, n), arena, out);
    }
  }
  int error = errno;
  snprintf(detail, capacity, "%s (os error %d)", strerror(error), error);
  return detail;
}

/* Refuses the first member of `obj` the reference does not know (`unknown config key <section>.<key>`). */
static bool check_known(cfg_ctx_t *c, const char *section, const femu_json_val_t *obj, const char *const *keys,
                        size_t count) {
  for (size_t i = 0U; i < obj->u.object_val.count; i++) {
    femu_slice_t key = obj->u.object_val.members[i].key;
    if (!key_in(key, keys, count)) {
      if (c->detail != NULL) {
        femu_ps_buf_str(c->detail, "unknown config key ");
        femu_ps_buf_str(c->detail, section);
        return cfg_fail_text(c, ".", key, "");
      }
      return cfg_fail(c, "unknown config key %s.%.*s", section, (int)key.len, (const char *)key.ptr);
    }
  }
  return true;
}

/* Notes every member of `obj` outside `implemented`. */
static void note_unimplemented(cfg_ctx_t *c, const char *section, const femu_json_val_t *obj,
                               const char *const *implemented, size_t count) {
  for (size_t i = 0U; i < obj->u.object_val.count; i++) {
    femu_slice_t key = obj->u.object_val.members[i].key;
    if (!key_in(key, implemented, count)) cfg_note_ignored(c, section, key);
  }
}

static bool read_unimplemented_section(cfg_ctx_t *c, const femu_json_val_t *root, const cfg_section_t *s) {
  const femu_json_val_t *v = member(root, s->name);
  if (v == NULL) return true;
  if (v->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "%s must be an object, found %s", s->name, kind_phrase(v));
  if (!check_known(c, s->name, v, s->keys, s->count)) return false;
  note_unimplemented(c, s->name, v, NULL, 0U);
  return true;
}

static bool read_remote_config(cfg_ctx_t *c, const femu_json_val_t *root) {
  const femu_json_val_t *section = member(root, "remoteConfig");
  if (!section) return true;
  if (section->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "remoteConfig must be an object, found %s", kind_phrase(section));
  if (!check_known(c, "remoteConfig", section, k_remote_config_keys, COUNT_OF(k_remote_config_keys))) return false;
  const femu_json_val_t *user = member(section, "updateUser");
  if (!user) return true;
  if (user->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "remoteConfig.updateUser must be an object");
  static const char *const fields[] = {"email", "name", "imageUrl"};
  if (!check_known(c, "remoteConfig.updateUser", user, fields, COUNT_OF(fields))) return false;
  for (size_t i = 0; i < COUNT_OF(fields); i++) {
    const femu_json_val_t *v = member(user, fields[i]);
    if (!v && i) continue;
    if (!v) return cfg_fail(c, "remoteConfig.updateUser.email is required");
    femu_slice_t text = v->kind == FEMU_JSON_STRING ? v->u.str_val : (femu_slice_t){0};
    size_t count = 0;
    bool valid = text.len && text.len <= 2048;
    for (size_t j = 0; valid && j < text.len; j++) {
      uint8_t b = text.ptr[j];
      count += (b & 192U) != 128U;
      valid = b >= 32 && b != 127 && !(j && text.ptr[j-1] == 194 && b <= 159);
    }
    if (!valid || count > 512) return cfg_fail(c, "remoteConfig.updateUser.%s must be a string of 1 to 512 characters without control characters", fields[i]);
    if (!i && !memchr(text.ptr, '@', text.len)) return cfg_fail(c, "remoteConfig.updateUser.email must be an email address");
    char *dst = c->cfg->profile.remote_update_user[i];
    memcpy(dst, text.ptr, text.len);
    dst[text.len] = 0;
  }
  return true;
}

static bool read_scheduler_zone(cfg_ctx_t *c, const femu_json_val_t *value) {
  if (value == NULL) return true;
  if (value->kind != FEMU_JSON_STRING) return cfg_fail(c, "scheduler.defaultTimeZone must be a time zone name");
  const femu_slice_t name = value->u.str_val;
  char zone[sizeof(c->cfg->scheduler.default_time_zone)];
  _Static_assert(sizeof(zone) == 64U, "The zone input bound must match the scheduler buffer");
  if (femu_config_zone_input(name.ptr, name.len)) {
    memcpy(zone, name.ptr, name.len);
    zone[name.len] = 0;
    const uint8_t *bytes;
    size_t length;
    if (strcmp(zone, "Factory") != 0 && femu_tzdb_lookup(zone, &bytes, &length)) {
      memcpy(c->cfg->scheduler.default_time_zone, zone, name.len + 1U);
      return true;
    }
  }
  static const char prefix[] = "scheduler.defaultTimeZone: unknown time zone ";
  if (c->detail != NULL) {
    femu_ps_buf_str(c->detail, prefix);
    femu_ps_buf_debug_str(c->detail, name.ptr, name.len);
    return false;
  }
  char quoted[160];
  debug_quote(name, quoted, sizeof(quoted));
  return cfg_fail(c, "%s%s", prefix, quoted);
}

static bool scheduler_mode_matches(const femu_json_val_t *value, const char *mode) {
  return value->kind == FEMU_JSON_STRING && femu_slice_eq(value->u.str_val, femu_slice_from_cstr(mode));
}

static uint8_t scheduler_modes(const femu_json_val_t *catch_up, const femu_json_val_t *clock,
                               femu_scheduler_config_t *scheduler) {
  bool valid = true;
  if (catch_up != NULL) {
    if (scheduler_mode_matches(catch_up, "all")) scheduler->catch_up = FEMU_SCHED_CATCH_UP_ALL;
    else if (scheduler_mode_matches(catch_up, "latest")) scheduler->catch_up = FEMU_SCHED_CATCH_UP_LATEST;
    else if (scheduler_mode_matches(catch_up, "none")) scheduler->catch_up = FEMU_SCHED_CATCH_UP_NONE;
    else valid = false;
  }
  return femu_config_scheduler_refusal(valid, clock == NULL || scheduler_mode_matches(clock, "virtual"),
                                     clock != NULL && scheduler_mode_matches(clock, "wall"));
}

static bool read_scheduler(cfg_ctx_t *c, const femu_json_val_t *root) {
  const femu_json_val_t *section = member(root, "scheduler");
  if (section == NULL) return true;
  if (section->kind != FEMU_JSON_OBJECT) {
    return cfg_fail(c, "scheduler must be an object, found %s", kind_phrase(section));
  }
  if (!check_known(c, "scheduler", section, k_scheduler_keys, COUNT_OF(k_scheduler_keys))) return false;
  femu_scheduler_config_t *scheduler = &c->cfg->scheduler;
  const femu_json_val_t *overlap = member(section, "overlap");
  if (overlap != NULL) {
    static const char *const values[] = {"allow", "skip", "queue", "reject", "skip-in-flight"};
    for (size_t i = 0U; overlap->kind == FEMU_JSON_STRING && i < COUNT_OF(values); i++) {
      if (femu_slice_eq(overlap->u.str_val, femu_slice_from_cstr(values[i]))) {
        scheduler->overlap = (femu_scheduler_overlap_t)(FEMU_SCHED_OVERLAP_ALLOW + i);
        break;
      }
    }
    if (scheduler->overlap == FEMU_SCHED_OVERLAP_DEFAULT) {
      return cfg_fail(c, "scheduler.overlap must be one of allow, skip, queue, reject, skip-in-flight");
    }
  }
  switch (scheduler_modes(member(section, "catchUp"), member(section, "clock"), scheduler)) {
    case 1: return cfg_fail(c, "scheduler.catchUp must be one of all, latest, none");
    case 2: return cfg_fail(c, "scheduler.clock \"wall\" is declared but not implemented; use \"virtual\"");
    case 3: return cfg_fail(c, "scheduler.clock must be \"virtual\" (\"wall\" is declared but not implemented)");
  }
  const femu_json_val_t *cap = member(section, "maxCatchUpRuns");
  if (cap != NULL) {
    if (cap->kind != FEMU_JSON_INT64 || cap->u.int64_val < 1 || cap->u.int64_val > 100000) {
      return cfg_fail(c, "scheduler.maxCatchUpRuns must be an integer from 1 to 100000");
    }
    scheduler->max_catch_up_runs = (uint32_t)cap->u.int64_val;
  }
  if (!read_scheduler_zone(c, member(section, "defaultTimeZone"))) return false;
  return true;
}

/* A path a configuration names: a non-empty string without control characters that fits `FEMU_CONFIG_MAX_PATH`. */
static bool read_path(cfg_ctx_t *c, const char *name, const femu_json_val_t *v, char out[FEMU_CONFIG_MAX_PATH]) {
  if (v->kind != FEMU_JSON_STRING) return cfg_fail(c, "%s must be a string, found %s", name, kind_phrase(v));
  femu_slice_t s = v->u.str_val;
  if (s.len == 0U) return cfg_fail(c, "%s must not be empty", name);
  if (s.len >= FEMU_CONFIG_MAX_PATH) return cfg_fail(c, "%s is longer than %u bytes", name, FEMU_CONFIG_MAX_PATH - 1U);
  for (size_t i = 0U; i < s.len; i++) {
    if (s.ptr[i] < 0x20U || s.ptr[i] == 0x7FU) return cfg_fail(c, "%s must be a path without control characters", name);
  }
  memcpy(out, s.ptr, s.len);
  out[s.len] = '\0';
  return true;
}

/* --- Sections --- */

static bool read_profile(cfg_ctx_t *c, const femu_json_val_t *root) {
  femu_profile_t *p = &c->cfg->profile;
  const femu_json_val_t *v = member(root, "profile");
  if (v != NULL) {
    if (v->kind != FEMU_JSON_STRING) return cfg_fail(c, "profile must be a string");
    femu_profile_kind_t kind;
    if (!femu_profile_parse(v->u.str_val, &kind)) {
      if (femu_slice_eq(v->u.str_val, femu_slice_from_cstr("firebase"))) {
        return cfg_fail(c,
                        "profile \"firebase\" was renamed to \"emulator\" in fireemu 0.7.0; the profiles are \"strict\" "
                        "(production behaviour, the default) and \"emulator\" (the pinned official emulators)");
      }
      char quoted[160];
      debug_quote(v->u.str_val, quoted, sizeof(quoted));
      return cfg_fail(c, "unknown profile %s", quoted);
    }
    femu_profile_set(p, kind);
    femu_profile_set_production_exact(p, false);
  }
  v = member(root, "productionExact");
  if (v != NULL) {
    if (v->kind != FEMU_JSON_BOOL) return cfg_fail(c, "productionExact must be a boolean");
    if (v->u.bool_val && p->kind != FEMU_PROFILE_STRICT) {
      return cfg_fail(c, "productionExact requires the strict profile");
    }
    femu_profile_set_production_exact(p, v->u.bool_val);
  }
  return true;
}

static femu_arena_t *auth_arena(cfg_ctx_t *c);

/* Matches Rust `char::is_whitespace() || char::is_control()` over UTF-8. */
static bool firestore_location_valid(femu_slice_t s) {
  if (s.len == 0U || s.ptr == NULL) return false;
  size_t i = 0U;
  while (i < s.len) {
    uint8_t b0 = s.ptr[i];
    if (b0 < 0x80U) {
      if (!femu_firestore_location_cp_ok((uint32_t)b0)) return false;
      i++;
      continue;
    }
    size_t step = femu_utf8_step(s.ptr, s.len, i);
    if (step == 0U) return false;
    uint32_t cp = 0U;
    if (step == 2U) {
      cp = ((uint32_t)(b0 & 0x1FU) << 6) | (uint32_t)(s.ptr[i + 1U] & 0x3FU);
    } else if (step == 3U) {
      cp = ((uint32_t)(b0 & 0x0FU) << 12) | ((uint32_t)(s.ptr[i + 1U] & 0x3FU) << 6) |
           (uint32_t)(s.ptr[i + 2U] & 0x3FU);
    } else {
      cp = ((uint32_t)(b0 & 0x07U) << 18) | ((uint32_t)(s.ptr[i + 1U] & 0x3FU) << 12) |
           ((uint32_t)(s.ptr[i + 2U] & 0x3FU) << 6) | (uint32_t)(s.ptr[i + 3U] & 0x3FU);
    }
    if (!femu_firestore_location_cp_ok(cp)) return false;
    i += step;
  }
  return true;
}

static bool femu_config_catalog_id(femu_slice_t value, const char *prefix) {
  size_t n = strlen(prefix);
  if (value.len != n + 10 || memcmp(value.ptr, prefix, n)) return false;
  for (size_t i = 0; i < 10; ++i) {
    uint8_t b = value.ptr[n+i];
    if (i == 4 || i == 7 ? b != '-' : b < '0' || b > '9') return false;
  }
  return true;
}

static unsigned two_way(const femu_json_val_t *v, const char *first, const char *second);

static bool read_firestore_bounds(cfg_ctx_t *c, const femu_json_val_t *fs) {
  femu_config_t *cfg = c->cfg;
  const femu_json_val_t *mode = member(fs, "apiMode");
  if (mode) {
    if (mode->kind != FEMU_JSON_STRING)
      return cfg_fail(c, "firestore.apiMode must be a string (one of \"native\", \"mongodb-compatible\"), found %s", kind_phrase(mode));
    unsigned api = two_way(mode, "native", "mongodb-compatible");
    if (api == 2U) {
      char quoted[160];
      debug_quote(mode->u.str_val, quoted, sizeof(quoted));
      return cfg_fail(c, "unknown firestore.apiMode %s", quoted);
    }
    cfg->firestore_mongodb = api == 1U;
  }
  const femu_json_val_t *file = member(fs, "textIndexDefinitionFile");
  cfg->has_text_index_file = file != NULL;
  if (file && !(file->kind == FEMU_JSON_STRING && !file->u.str_val.len) && !read_path(c, "firestore.textIndexDefinitionFile", file, cfg->firestore_text_index_file)) return false;
  const femu_json_val_t *history = member(fs, "history");
  if (history) {
    static const char *const keys[] = {"maxVersionsPerPath", "maxBytes"};
    if (history->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "firestore.history must be an object");
    if (!check_known(c, "firestore.history", history, keys, COUNT_OF(keys))) return false;
    const femu_json_val_t *versions = member(history, keys[0]), *bytes = member(history, keys[1]);
    if (versions && femu_config_unsigned_number(versions, 1, 1000000, &cfg->history_versions) != FEMU_CONFIG_NUMBER_OK)
      return cfg_fail(c, "firestore.history.maxVersionsPerPath must be a whole number from 1 to 1000000");
    if (bytes && femu_config_unsigned_number(bytes, 1048576, 1073741824, &cfg->history_bytes) != FEMU_CONFIG_NUMBER_OK)
      return cfg_fail(c, "firestore.history.maxBytes must be a whole number of bytes from 1048576 to 1073741824");
  }
  const femu_json_val_t *ttl = member(fs, "ttlSweepIntervalSeconds");
  if (ttl) {
    if (femu_config_unsigned_number(ttl, 0, UINT64_MAX, &cfg->ttl_sweep_seconds) != FEMU_CONFIG_NUMBER_OK)
      return cfg_fail(c, "firestore.ttlSweepIntervalSeconds must be a whole number of seconds");
    if (!cfg->ttl_sweep_seconds || cfg->ttl_sweep_seconds > 259200)
      return cfg_fail(c, "firestore.ttlSweepIntervalSeconds must be between 1 and 259200, the documented outer bound on how long an expired document survives");
  }
  if (cfg->firestore_mongodb && !cfg->profile.firestore_enterprise)
    return cfg_fail(c, "standard edition cannot use the mongodb-compatible API mode");
  return true;
}

static bool read_hosting(cfg_ctx_t *c, const femu_json_val_t *root) {
  const femu_json_val_t *h = member(root, "hosting");
  bool *fields[] = {&c->cfg->profile.hosting_cache_control_production, &c->cfg->profile.hosting_client_country_ignored};
  const char *defaults[] = {"none", "honoured"}, *exact[] = {"production", "ignored"};
  if (h && h->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "hosting must be an object");
  if (h) {
    for (size_t i = 0; i < h->u.object_val.count; i++) {
      femu_slice_t key = h->u.object_val.members[i].key;
      if (!key_in(key, k_hosting_keys, COUNT_OF(k_hosting_keys))) {
        char quoted[160];
        debug_quote(key, quoted, sizeof(quoted));
        return cfg_fail(c, "hosting: unknown key %s", quoted);
      }
    }
  }
  for (size_t i = 0; i < COUNT_OF(fields); i++) {
    const char *key = k_hosting_keys[i];
    const femu_json_val_t *v = member(h, key);
    unsigned mode = v ? two_way(v, defaults[i], exact[i]) : c->cfg->profile.production_exact;
    if (mode == 2U) return cfg_fail(c, "hosting.%s must be \"%s\" or \"%s\"", key, defaults[i], exact[i]);
    if (mode && c->cfg->profile.kind != FEMU_PROFILE_STRICT)
      return cfg_fail(c, "hosting.%s \"%s\" requires the strict profile", key, exact[i]);
    *fields[i] = mode != 0;
    if (v) c->cfg->profile.explicit_keys |= 1U << (i ? FEMU_DEVDEF_HOSTING_CLIENT_COUNTRY : FEMU_DEVDEF_HOSTING_CACHE_CONTROL);
  }
  return true;
}

static bool limit_id(femu_slice_t s) {
  for (size_t i = 0; i < s.len; i++) {
    uint8_t b = s.ptr[i];
    if ((b < 'A' || b > 'Z') && (b < '0' || b > '9') && b != '-') return false;
  }
  return s.len != 0;
}

static bool severity(cfg_ctx_t *c, const char *path, const femu_json_val_t *v, bool allow_id) {
  if (!v || v->kind != FEMU_JSON_STRING) return cfg_fail(c, "%s must be a string", path);
  static const char *const names[] = {"notice", "warning", "critical"};
  if (key_in(v->u.str_val, names, COUNT_OF(names)) || (allow_id && limit_id(v->u.str_val))) return true;
  char quoted[160];
  debug_quote(v->u.str_val, quoted, sizeof(quoted));
  return cfg_fail(c, "%s has an unsupported value %s", path, quoted);
}

static bool thresholds(cfg_ctx_t *c, const femu_json_val_t *a, const char *path, bool per_limit) {
  if (a->kind != FEMU_JSON_ARRAY) return cfg_fail(c, "%s must be an array", path);
  for (size_t i = 0; i < a->u.array_val.count; i++) {
    const femu_json_val_t *row = &a->u.array_val.items[i];
    static const char *const keys[] = {"basisPoints", "severity"};
    char name[512];
    snprintf(name, sizeof(name), "%s[%zu]", path, i);
    if (row->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "%s must be an object", name);
    if (!check_known(c, name, row, keys, COUNT_OF(keys))) return false;
    const femu_json_val_t *v = member(row, keys[0]);
    uint64_t points;
    if (!v || femu_config_unsigned_number(v, 0, UINT64_MAX, &points) != FEMU_CONFIG_NUMBER_OK)
      return cfg_fail(c, "%s.basisPoints must be an integer", name);
    if (!points || points > 10000) return cfg_fail(c, "%s.basisPoints must be an integer from 1 through 10000", name);
    snprintf(name, sizeof(name), "%s[%zu].severity", path, i);
    if (!severity(c, name, member(row, keys[1]), false)) return false;
  }
  if (!a->u.array_val.count) return true;
  return cfg_fail(c, "%s", per_limit ? "limits.perLimitWarningThresholds is not implemented; use an empty object" :
                                      "limits.warningThresholds is not implemented; use an empty array");
}

static bool read_limits(cfg_ctx_t *c, const femu_json_val_t *root) {
  const femu_json_val_t *l = member(root, "limits");
  if (!l) return true;
  if (l->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "limits must be an object");
  if (!check_known(c, "limits", l, k_limits_keys, COUNT_OF(k_limits_keys))) return false;
  const char *catalogs[] = {"catalog", "queryCatalog", "rulesCatalog"};
  const char *prefixes[] = {"firestore-standard-", "firestore-standard-query-", "firebase-rules-"};
  for (size_t i = 0; i < COUNT_OF(catalogs); i++) {
    const femu_json_val_t *v = member(l, catalogs[i]);
    if (!v || (i == 1 && v->kind == FEMU_JSON_NULL)) continue;
    if (v->kind != FEMU_JSON_STRING) return cfg_fail(c, "limits.%s must be a string", catalogs[i]);
    if (!femu_config_catalog_id(v->u.str_val, prefixes[i]) &&
        (i || !femu_config_catalog_id(v->u.str_val, "firestore-enterprise-native-")))
      return cfg_fail(c, "limits.%s has an invalid catalog id", catalogs[i]);
  }
  const femu_json_val_t *v = member(l, "enforcement");
  if (v && v->kind != FEMU_JSON_STRING) return cfg_fail(c, "limits.enforcement must be a string");
  if (v && two_way(v, "observe", "strict")) {
    if (two_way(v, "observe", "strict") == 1) return cfg_fail(c, "limits.enforcement is not implemented; use \"observe\"");
    char quoted[160];
    debug_quote(v->u.str_val, quoted, sizeof(quoted));
    return cfg_fail(c, "limits.enforcement has an unsupported value %s", quoted);
  }
  v = member(l, "warningThresholds");
  if (v && !thresholds(c, v, "limits.warningThresholds", false)) return false;
  v = member(l, "perLimitWarningThresholds");
  if (v && v->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "limits.perLimitWarningThresholds must be an object");
  for (size_t i = 0; v && i < v->u.object_val.count; i++) {
    femu_slice_t key = v->u.object_val.members[i].key;
    char path[384];
    if (!limit_id(key)) {
      debug_quote(key, path, sizeof(path));
      return cfg_fail(c, "limits.perLimitWarningThresholds has an invalid limit id %s", path);
    }
    snprintf(path, sizeof(path), "limits.perLimitWarningThresholds.%.*s", (int)key.len, (const char *)key.ptr);
    if (!thresholds(c, v->u.object_val.members[i].value, path, true)) return false;
  }
  v = member(l, "warningsAsErrors");
  if (v && v->kind != FEMU_JSON_ARRAY) return cfg_fail(c, "limits.warningsAsErrors must be an array");
  for (size_t i = 0; v && i < v->u.array_val.count; i++) {
    char path[80];
    snprintf(path, sizeof(path), "limits.warningsAsErrors[%zu]", i);
    if (!severity(c, path, &v->u.array_val.items[i], true)) return false;
  }
  if (v && v->u.array_val.count) return cfg_fail(c, "limits.warningsAsErrors is not implemented; use an empty array");
  v = member(l, "quotaAccounting");
  if (v && v->kind != FEMU_JSON_STRING) return cfg_fail(c, "limits.quotaAccounting must be a string");
  if (v && !femu_slice_eq(v->u.str_val, femu_slice_from_cstr("off"))) {
    if (two_way(v, "observe", "enforce") != 2) return cfg_fail(c, "limits.quotaAccounting is not implemented; use \"off\"");
    char quoted[160];
    debug_quote(v->u.str_val, quoted, sizeof(quoted));
    return cfg_fail(c, "limits.quotaAccounting has an unsupported value %s", quoted);
  }
  v = member(l, "firestorePlan");
  if (!v) return true;
  if (v->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "limits.firestorePlan must be an object");
  static const char *const keys[] = {"billingEnabled", "compositeIndexLimitOverride", "singleFieldConfigLimitOverride", "enterpriseIndexLimitOverride"};
  if (!check_known(c, "limits.firestorePlan", v, keys, COUNT_OF(keys))) return false;
  const femu_json_val_t *billing = member(v, keys[0]);
  if (billing && billing->kind != FEMU_JSON_BOOL) return cfg_fail(c, "limits.firestorePlan.billingEnabled must be a boolean");
  if (billing && billing->u.bool_val) return cfg_fail(c, "limits.firestorePlan.billingEnabled is not implemented; use false");
  for (size_t i = 1; i < COUNT_OF(keys); i++) {
    const femu_json_val_t *field = member(v, keys[i]);
    if (!field || field->kind == FEMU_JSON_NULL) continue;
    uint64_t number;
    if (femu_config_unsigned_number(field, 0, UINT64_MAX, &number) != FEMU_CONFIG_NUMBER_OK)
      return cfg_fail(c, "limits.firestorePlan.%s must be a non-negative integer or null", keys[i]);
    return cfg_fail(c, "limits.firestorePlan.%s is not implemented; use null", keys[i]);
  }
  return true;
}

static bool read_firestore(cfg_ctx_t *c, const femu_json_val_t *root) {
  const femu_json_val_t *fs = member(root, "firestore");
  if (fs == NULL) return true;
  if (fs->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "firestore must be an object, found %s", kind_phrase(fs));
  if (!check_known(c, "firestore", fs, k_firestore_keys, COUNT_OF(k_firestore_keys))) return false;
  const femu_json_val_t *edition = member(fs, "edition");
  if (edition != NULL) {
    if (edition->kind != FEMU_JSON_STRING) {
      return cfg_fail(c, "firestore.edition must be a string (one of \"standard\", \"enterprise\"), found %s",
                      kind_phrase(edition));
    }
    bool standard = femu_slice_eq(edition->u.str_val, femu_slice_from_cstr("standard"));
    bool enterprise = femu_slice_eq(edition->u.str_val, femu_slice_from_cstr("enterprise"));
    if (!standard && !enterprise) {
      char quoted[160];
      debug_quote(edition->u.str_val, quoted, sizeof(quoted));
      return cfg_fail(c, "unknown firestore.edition %s", quoted);
    }
    c->cfg->profile.firestore_enterprise = enterprise;
  }
  if (!read_firestore_bounds(c, fs)) return false;
  const femu_json_val_t *rules = member(fs, "rules");
  if (rules != NULL && rules->kind != FEMU_JSON_STRING) {
    return cfg_fail(c, "firestore.rules must be a string, found %s", kind_phrase(rules));
  }
  const femu_json_val_t *created = member(fs, "databaseCreateTime");
  if (created != NULL) {
    if (created->kind != FEMU_JSON_STRING) return cfg_fail(c, "firestore.databaseCreateTime must be an RFC 3339 string");
    size_t at = 0U;
    if (femu_parse_rfc3339(created->u.str_val, &c->cfg->firestore_create_time, &at) != FEMU_CLOCK_OK) {
      return cfg_fail(c, "firestore.databaseCreateTime: invalid RFC 3339 timestamp at byte %zu: expected %s",
                      at, femu_rfc3339_expected(created->u.str_val, at));
    }
    c->cfg->has_firestore_create_time = true;
  }
  const femu_json_val_t *cooldown = member(fs, "deletedDatabaseIdCooldownSeconds");
  if (cooldown != NULL) {
    if (cooldown->kind != FEMU_JSON_INT64 || cooldown->u.int64_val < 0 || cooldown->u.int64_val > 300) {
      return cfg_fail(c, "firestore.deletedDatabaseIdCooldownSeconds must be a whole number of seconds from 0 to "
                         "production's 300");
    }
    c->cfg->has_deleted_database_id_cooldown = true;
    c->cfg->deleted_database_id_cooldown_seconds = cooldown->u.int64_val;
  }
  /* `firestore.indexFile`: the default database's `firestore.indexes.json` (reference `config.rs` 6591, which reads
   * any other kind as absent). An empty path, control characters or an oversized one are refused here. */
  const femu_json_val_t *index_file = member(fs, "indexFile");
  if (index_file != NULL && index_file->kind == FEMU_JSON_STRING &&
      !read_path(c, "firestore.indexFile", index_file, c->cfg->firestore_index_file)) {
    return false;
  }
  /* `firestore.location` (reference `config.rs` 6519): non-empty string without whitespace or control chars. */
  const femu_json_val_t *location = member(fs, "location");
  if (location != NULL) {
    if (location->kind != FEMU_JSON_STRING || !firestore_location_valid(location->u.str_val)) {
      return cfg_fail(c, "firestore.location must be a non-empty string without whitespace or control characters");
    }
    femu_arena_t *owned = auth_arena(c);
    if (owned == NULL) return cfg_fail(c, "out of memory");
    uint8_t *copy = (uint8_t *)femu_arena_alloc(owned, location->u.str_val.len + 1U);
    if (copy == NULL) return cfg_fail(c, "out of memory");
    memcpy(copy, location->u.str_val.ptr, location->u.str_val.len);
    copy[location->u.str_val.len] = '\0';
    c->cfg->profile.firestore_location = femu_slice_from_bytes(copy, location->u.str_val.len);
  }
  /* `firestore.missingIndexes` (reference `config.rs` 6548): `refuse` requires the strict profile. */
  const femu_json_val_t *missing = member(fs, "missingIndexes");
  if (missing != NULL) {
    bool report = missing->kind == FEMU_JSON_STRING && femu_slice_eq(missing->u.str_val, femu_slice_from_cstr("report"));
    bool refuse = missing->kind == FEMU_JSON_STRING && femu_slice_eq(missing->u.str_val, femu_slice_from_cstr("refuse"));
    if (!report && !refuse) return cfg_fail(c, "firestore.missingIndexes must be \"report\" or \"refuse\"");
    if (refuse && c->cfg->profile.kind != FEMU_PROFILE_STRICT) {
      return cfg_fail(c, "firestore.missingIndexes \"refuse\" requires the strict profile");
    }
    c->cfg->profile.missing_indexes = refuse ? FEMU_MISSING_INDEXES_REFUSE : FEMU_MISSING_INDEXES_REPORT;
  }
  /* `firestore.listenStreamLifetime` (reference `config.rs` 6569): `oneHour` requires the strict profile. */
  const femu_json_val_t *lifetime = member(fs, "listenStreamLifetime");
  if (lifetime != NULL) {
    bool one_hour =
        lifetime->kind == FEMU_JSON_STRING && femu_slice_eq(lifetime->u.str_val, femu_slice_from_cstr("oneHour"));
    bool unlimited =
        lifetime->kind == FEMU_JSON_STRING && femu_slice_eq(lifetime->u.str_val, femu_slice_from_cstr("unlimited"));
    if (!one_hour && !unlimited) {
      return cfg_fail(c, "firestore.listenStreamLifetime must be \"oneHour\" or \"unlimited\"");
    }
    if (one_hour && c->cfg->profile.kind != FEMU_PROFILE_STRICT) {
      return cfg_fail(c, "firestore.listenStreamLifetime \"oneHour\" requires the strict profile");
    }
    c->cfg->profile.listen_stream_lifetime_one_hour = one_hour;
    c->cfg->profile.explicit_keys |= 1U << (unsigned)FEMU_DEVDEF_FIRESTORE_LISTEN_STREAM_LIFETIME;
  }
  const femu_json_val_t *enforce_limits = member(fs, "enforceLimits");
  if (enforce_limits != NULL) {
    if (enforce_limits->kind != FEMU_JSON_BOOL) {
      return cfg_fail(c, "firestore.enforceLimits must be a boolean, found %s", kind_phrase(enforce_limits));
    }
    c->cfg->profile.enforce_limits = enforce_limits->u.bool_val;
  }
  for (size_t i = 0U; i < fs->u.object_val.count; i++) {
    femu_slice_t key = fs->u.object_val.members[i].key;
    static const char *const bounds[] = {"apiMode", "history", "textIndexDefinitionFile", "ttlSweepIntervalSeconds"};
    if (key_in(key, bounds, COUNT_OF(bounds))) continue;
    if (femu_slice_eq(key, femu_slice_from_cstr("databaseCreateTime"))) continue;
    if (femu_slice_eq(key, femu_slice_from_cstr("deletedDatabaseIdCooldownSeconds"))) continue;
    if (femu_slice_eq(key, femu_slice_from_cstr("edition"))) continue;
    if (femu_slice_eq(key, femu_slice_from_cstr("enforceLimits"))) continue;
    if (femu_slice_eq(key, femu_slice_from_cstr("indexFile"))) continue;
    if (femu_slice_eq(key, femu_slice_from_cstr("listenStreamLifetime"))) continue;
    if (femu_slice_eq(key, femu_slice_from_cstr("location"))) continue;
    if (femu_slice_eq(key, femu_slice_from_cstr("missingIndexes"))) continue;
    if (femu_slice_eq(key, femu_slice_from_cstr("rules"))) {
      cfg_note(c, "firestore.rules is accepted but never read; set the Firestore rules file with rules.source (or "
                  "firestore.rules in firebase.json)");
    } else {
      cfg_note_ignored(c, "firestore", key);
    }
  }
  return true;
}

/* `projects` (reference `config.rs` 6651): `unknownProjects` is `serve` or `refuse` (the strict profile then serves
 * the daemon's project only); `requireDemoPrefix` (6653) is kept for the control API's session creation, the only
 * place this build applies it. */
static bool read_projects(cfg_ctx_t *c, const femu_json_val_t *root) {
  const femu_json_val_t *p = member(root, "projects");
  if (p == NULL) return true;
  if (p->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "projects must be an object, found %s", kind_phrase(p));
  if (!check_known(c, "projects", p, k_projects_keys, COUNT_OF(k_projects_keys))) return false;
  const femu_json_val_t *unknown = member(p, "unknownProjects");
  if (unknown != NULL) {
    bool serve = unknown->kind == FEMU_JSON_STRING && femu_slice_eq(unknown->u.str_val, femu_slice_from_cstr("serve"));
    bool refuse = unknown->kind == FEMU_JSON_STRING && femu_slice_eq(unknown->u.str_val, femu_slice_from_cstr("refuse"));
    if (!serve && !refuse) return cfg_fail(c, "projects.unknownProjects must be \"serve\" or \"refuse\"");
    c->cfg->profile.refuse_unknown_projects = refuse;
  }
  const femu_json_val_t *demo = member(p, "requireDemoPrefix");
  if (demo != NULL) {
    if (demo->kind != FEMU_JSON_BOOL) {
      return cfg_fail(c, "projects.requireDemoPrefix must be a boolean, found %s", kind_phrase(demo));
    }
    c->cfg->has_require_demo_prefix = true;
    c->cfg->require_demo_prefix = demo->u.bool_val;
  }
  return true;
}

static bool read_schema_number(cfg_ctx_t *c, const femu_json_val_t *v, const char *section, const char *name,
                               uint64_t minimum, uint64_t maximum, uint64_t *out) {
  uint32_t issue = femu_config_unsigned_number(v, minimum, maximum, out);
  if (issue == FEMU_CONFIG_NUMBER_OK) return true;
  if (issue == FEMU_CONFIG_NUMBER_LOW) return cfg_fail(c, "%s.%s must be at least %" PRIu64, section, name, minimum);
  if (issue == FEMU_CONFIG_NUMBER_HIGH) return cfg_fail(c, "%s.%s must be at most %" PRIu64, section, name, maximum);
  if (issue == FEMU_CONFIG_NUMBER_HINT) {
    char number[FEMU_JSON_F64_MAX_BYTES];
    if (!femu_json_format_f64(v->u.double_val, number)) return cfg_fail(c, "cannot format number");
    return cfg_fail(c, "%s.%s must be an integer, found %s (write %.0f)", section, name, number, v->u.double_val);
  }
  return cfg_fail(c, "%s.%s must be an integer, found %s", section, name, kind_phrase(v));
}

static bool read_port(cfg_ctx_t *c, const femu_json_val_t *d, const char *name, bool *has, uint16_t *port) {
  const femu_json_val_t *v = member(d, name);
  if (v == NULL) return true;
  uint64_t number;
  if (!read_schema_number(c, v, "daemon", name, 0U, UINT16_MAX, &number)) return false;
  *has = true;
  *port = (uint16_t)number;
  return true;
}

/* The reference checks schema constraints in key order after all field-specific diagnostics. */
static bool read_schema_numbers(cfg_ctx_t *c, const femu_json_val_t *root) {
  femu_config_t *cfg = c->cfg;
  const femu_json_val_t *d = member(root, "daemon");
  if (d != NULL &&
      (!read_port(c, d, "databasePort", &cfg->has_database_port, &cfg->database_port) ||
       !read_port(c, d, "firestorePort", &cfg->has_firestore_port, &cfg->firestore_port) ||
       !read_port(c, d, "hostingPort", &cfg->has_hosting_port, &cfg->hosting_port) ||
       !read_port(c, d, "functionsPort", &cfg->has_functions_port, &cfg->functions_port) ||
       !read_port(c, d, "httpPort", &cfg->has_http_port, &cfg->http_port) ||
       !read_port(c, d, "pubsubPort", &cfg->has_pubsub_port, &cfg->pubsub_port) ||
       (member(d, "seed") != NULL && !read_schema_number(c, member(d, "seed"), "daemon", "seed", 0U, UINT64_MAX,
                                                          &cfg->functions_seed)) ||
       !read_port(c, d, "storagePort", &cfg->has_storage_port, &cfg->storage_port) ||
       !read_port(c, d, "tasksPort", &cfg->has_tasks_port, &cfg->tasks_port) ||
       !read_port(c, d, "eventarcPort", &cfg->has_eventarc_port, &cfg->eventarc_port) ||
       !read_port(c, d, "loggingPort", &cfg->has_logging_port, &cfg->logging_port) ||
       !read_port(c, d, "hubPort", &cfg->has_hub_port, &cfg->hub_port) ||
       !read_port(c, d, "uiPort", &cfg->has_ui_port, &cfg->ui_port))) return false;
  cfg->has_functions_seed = d != NULL && member(d, "seed") != NULL;
  const femu_json_val_t *maximum = member(member(root, "functions"), "maxGlobalConcurrency");
  return maximum == NULL || read_schema_number(c, maximum, "functions", "maxGlobalConcurrency", 1U, UINT64_MAX,
                                                &cfg->functions_max_running);
}

/* The arena that keeps the Auth settings the profile points at, made on first use. */
static femu_arena_t *auth_arena(cfg_ctx_t *c) {
  if (c->cfg->auth_arena != NULL) return c->cfg->auth_arena;
  femu_arena_t *arena = (femu_arena_t *)malloc(sizeof(*arena));
  if (arena == NULL) return NULL;
  if (!femu_arena_init(arena, 4096U)) {
    free(arena);
    return NULL;
  }
  c->cfg->auth_arena = arena;
  return arena;
}

static bool auth_copy(cfg_ctx_t *c, femu_slice_t s, femu_slice_t *out) {
  femu_arena_t *arena = auth_arena(c);
  uint8_t *p = arena != NULL ? (uint8_t *)femu_arena_alloc(arena, s.len + 1U) : NULL;
  if (p == NULL) return false;
  if (s.len > 0U) memcpy(p, s.ptr, s.len);
  p[s.len] = '\0';
  *out = femu_slice_from_bytes(p, s.len);
  return true;
}

/* `parse_auth_project_numbers` (config.rs 5513-5542): project IDs of lowercase letters, digits and `-`, numbers
 * as positive decimal strings without a leading zero that fit u64. */
static bool read_auth_project_numbers(cfg_ctx_t *c, const femu_json_val_t *v) {
  femu_profile_t *p = &c->cfg->profile;
  if (v->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "daemon.authProjectNumbers must be an object");
  size_t count = v->u.object_val.count;
  femu_arena_t *arena = auth_arena(c);
  femu_profile_project_number_t *rows =
      arena != NULL ? (femu_profile_project_number_t *)femu_arena_alloc(arena, (count + 1U) * sizeof(*rows)) : NULL;
  if (rows == NULL) return cfg_fail(c, "out of memory");
  for (size_t i = 0U; i < count; i++) {
    femu_slice_t project = v->u.object_val.members[i].key;
    bool project_ok = project.len > 0U;
    for (size_t k = 0U; project_ok && k < project.len; k++) {
      uint8_t ch = project.ptr[k];
      project_ok = (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-';
    }
    if (!project_ok) return cfg_fail(c, "invalid Auth project ID in number mapping");
    const femu_json_val_t *n = v->u.object_val.members[i].value;
    uint64_t number = 0U;
    bool number_ok = n->kind == FEMU_JSON_STRING && n->u.str_val.len > 0U && n->u.str_val.ptr[0] != '0';
    for (size_t k = 0U; number_ok && k < n->u.str_val.len; k++) {
      uint8_t d = n->u.str_val.ptr[k];
      number_ok = d >= '0' && d <= '9' && number <= (UINT64_MAX - (uint64_t)(d - '0')) / 10U;
      if (number_ok) number = number * 10U + (uint64_t)(d - '0');
    }
    if (!number_ok) return cfg_fail(c, "Auth project number must be a positive decimal string within u64");
    /* The parser keeps members sorted with the last of a repeated key, as the reference's map does. */
    if (!auth_copy(c, project, &rows[i].project)) return cfg_fail(c, "out of memory");
    rows[i].number = number;
  }
  p->auth_project_numbers = rows;
  p->auth_project_number_count = count;
  return true;
}

static bool read_daemon(cfg_ctx_t *c, const femu_json_val_t *root) {
  femu_config_t *cfg = c->cfg;
  cfg->task_clock_only_caller_times = cfg->profile.production_exact;
  const femu_json_val_t *d = member(root, "daemon");
  if (d == NULL) return true;
  if (d->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "daemon must be an object");
  if (!check_known(c, "daemon", d, k_daemon_keys, COUNT_OF(k_daemon_keys))) return false;
  const femu_json_val_t *caller_times = member(d, "callerTimes");
  if (caller_times != NULL) {
    if (caller_times->kind != FEMU_JSON_STRING ||
        (!femu_slice_eq(caller_times->u.str_val, femu_slice_from_cstr("clock")) &&
         !femu_slice_eq(caller_times->u.str_val, femu_slice_from_cstr("clockOrWall")))) {
      return cfg_fail(c, "daemon.callerTimes must be \"clock\" or \"clockOrWall\"");
    }
    cfg->task_clock_only_caller_times = femu_slice_eq(caller_times->u.str_val, femu_slice_from_cstr("clock"));
  }
  const femu_json_val_t *start = member(d, "clockStart");
  if (start != NULL) {
    if (start->kind != FEMU_JSON_STRING) return cfg_fail(c, "daemon.clockStart must be an RFC 3339 time string");
    size_t at = 0U;
    if (femu_parse_rfc3339(start->u.str_val, &cfg->clock_start, &at) != FEMU_CLOCK_OK) {
      return cfg_fail(c, "daemon.clockStart: invalid RFC 3339 timestamp at byte %zu", at);
    }
    cfg->has_clock_start = true;
  }
  const femu_json_val_t *project = member(d, "authProject");
  if (project != NULL) {
    if (project->kind != FEMU_JSON_STRING) return cfg_fail(c, "daemon.authProject must be a string, found %s", kind_phrase(project));
    if (!auth_copy(c, project->u.str_val, &cfg->auth_project)) return cfg_fail(c, "out of memory");
  }
  const femu_json_val_t *numbers = member(d, "authProjectNumbers");
  if (numbers != NULL && !read_auth_project_numbers(c, numbers)) return false;
  /* `clock_frozen`: `daemon.clock` decides; without it a pinned start stands still. */
  cfg->clock_frozen = cfg->has_clock_start;
  const femu_json_val_t *mode = member(d, "clock");
  if (mode != NULL) {
    if (mode->kind == FEMU_JSON_STRING && femu_slice_eq(mode->u.str_val, femu_slice_from_cstr("realtime"))) {
      cfg->clock_frozen = false;
      cfg->clock_realtime = true;
    } else if (mode->kind == FEMU_JSON_STRING && femu_slice_eq(mode->u.str_val, femu_slice_from_cstr("frozen"))) {
      cfg->clock_frozen = true;
    } else {
      return cfg_fail(c, "daemon.clock must be \"realtime\" or \"frozen\"");
    }
  }
  static const char *const k_read[] = {"storagePort", "firestorePort", "httpPort", "functionsPort", "hostingPort", "pubsubPort",
                                       "databasePort", "hubPort", "loggingPort", "uiPort", "clockStart", "clock", "callerTimes", "authProject",
                                       "authProjectNumbers", "tasksPort", "eventarcPort", "seed"};
  note_unimplemented(c, "daemon", d, k_read, COUNT_OF(k_read));
  return true;
}

static bool read_rules(cfg_ctx_t *c, const femu_json_val_t *root) {
  const femu_json_val_t *r = member(root, "rules");
  if (r == NULL) return true;
  if (r->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "rules must be an object, found %s", kind_phrase(r));
  if (!check_known(c, "rules", r, k_rules_keys, COUNT_OF(k_rules_keys))) return false;
  const femu_json_val_t *source = member(r, "source");
  if (source != NULL && !read_path(c, "rules.source", source, c->cfg->rules_source)) return false;
  const femu_json_val_t *denial = member(r, "denialLog");
  if (denial != NULL) {
    bool summary = denial->kind == FEMU_JSON_STRING && femu_slice_eq(denial->u.str_val, femu_slice_from_cstr("summary"));
    bool off = denial->kind == FEMU_JSON_STRING && femu_slice_eq(denial->u.str_val, femu_slice_from_cstr("off"));
    if (!summary && !off) return cfg_fail(c, "rules.denialLog must be \"summary\" or \"off\"");
    c->cfg->profile.rules_denial_log = summary;
  }
  const femu_json_val_t *exec_mode = member(r, "executionMode");
  if (exec_mode != NULL && exec_mode->kind == FEMU_JSON_STRING) {
    if (femu_slice_eq(exec_mode->u.str_val, femu_slice_from_cstr("disabled"))) {
      c->cfg->rules_disabled = true;
    } else if (!femu_slice_eq(exec_mode->u.str_val, femu_slice_from_cstr("native")) &&
               !femu_slice_eq(exec_mode->u.str_val, femu_slice_from_cstr("admin-bypass"))) {
      char quoted[256];
      debug_quote(exec_mode->u.str_val, quoted, sizeof(quoted));
      return cfg_fail(c, "rules.executionMode %s is declared but not implemented; use \"native\" or \"disabled\"",
                      quoted);
    }
  }
  static const char *const k_read[] = {"source", "denialLog", "executionMode"};
  note_unimplemented(c, "rules", r, k_read, COUNT_OF(k_read));
  return true;
}

/* The settings object `storage` keys fill, created on first use. */
static femu_storage_settings_t *storage_settings(cfg_ctx_t *c) {
  if (c->cfg->storage_settings == NULL) c->cfg->storage_settings = femu_storage_settings_new();
  return c->cfg->storage_settings;
}

/* `parse_storage_buckets`: `storage.buckets` or `storage.publicBuckets`, an array of bucket names Cloud Storage could
 * have created, each kept once. */
static bool read_storage_buckets(cfg_ctx_t *c, const femu_json_val_t *s, const char *key, femu_storage_list_t list) {
  const femu_json_val_t *v = member(s, key);
  if (v == NULL) return true;
  if (v->kind != FEMU_JSON_ARRAY) return cfg_fail(c, "storage.%s must be an array of bucket names", key);
  femu_storage_settings_t *settings = storage_settings(c);
  if (settings == NULL) return cfg_fail(c, "out of memory");
  for (size_t i = 0U; i < v->u.array_val.count; i++) {
    const femu_json_val_t *name = &v->u.array_val.items[i];
    if (name->kind != FEMU_JSON_STRING) return cfg_fail(c, "storage.%s[%zu] must be a bucket name string", key, i);
    const char *why = femu_storage_bucket_name_violation(name->u.str_val);
    if (why != NULL) {
      char quoted[512];
      debug_quote(name->u.str_val, quoted, sizeof(quoted));
      return cfg_fail(c, "storage.%s[%zu] %s is not a bucket name Cloud Storage accepts: %s", key, i, quoted, why);
    }
    if (!femu_storage_settings_add(settings, list, name->u.str_val)) return cfg_fail(c, "out of memory");
  }
  return true;
}

/* `storage.defaultBucket`: which of the project's two default bucket names exist under strict. */
static bool read_storage_default_bucket(cfg_ctx_t *c, const femu_json_val_t *s) {
  const femu_json_val_t *v = member(s, "defaultBucket");
  if (v == NULL) return true;
  static const char *const k_values[] = {"both", "firebasestorage.app", "appspot.com"};
  for (size_t i = 0U; v->kind == FEMU_JSON_STRING && i < COUNT_OF(k_values); i++) {
    if (!femu_slice_eq(v->u.str_val, femu_slice_from_cstr(k_values[i]))) continue;
    femu_storage_settings_t *settings = storage_settings(c);
    if (settings == NULL) return cfg_fail(c, "out of memory");
    settings->default_buckets = (femu_storage_default_buckets_t)i;
    return true;
  }
  return cfg_fail(c, "storage.defaultBucket must be \"both\", \"firebasestorage.app\" or \"appspot.com\"");
}

/* `parse_storage_cors`: an object from a bucket name to that bucket's `cors` list, each list read as the server reads
 * it, so a typo fails the start. Only the strict profile reads it (an empty object is accepted by both). */
static bool read_storage_cors(cfg_ctx_t *c, const femu_json_val_t *s) {
  const femu_json_val_t *v = member(s, "cors");
  if (v == NULL) return true;
  if (v->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "storage.cors must be an object from bucket name to CORS rules");
  for (size_t i = 0U; i < v->u.object_val.count; i++) {
    femu_slice_t bucket = v->u.object_val.members[i].key;
    char quoted[512];
    debug_quote(bucket, quoted, sizeof(quoted));
    const char *why = femu_storage_bucket_name_violation(bucket);
    if (why != NULL) {
      return cfg_fail(c, "storage.cors names %s, which is not a bucket name Cloud Storage accepts: %s", quoted, why);
    }
    femu_storage_settings_t *settings = storage_settings(c);
    if (settings == NULL) return cfg_fail(c, "out of memory");
    char why_rules[256];
    why_rules[0] = '\0';
    if (!femu_storage_settings_set_cors(settings, bucket, v->u.object_val.members[i].value, why_rules,
                                        sizeof(why_rules))) {
      return cfg_fail(c, "storage.cors[%s] %s", quoted, why_rules);
    }
  }
  if (v->u.object_val.count > 0U && c->cfg->profile.kind != FEMU_PROFILE_STRICT) {
    return cfg_fail(c, "storage.cors requires the strict profile");
  }
  return true;
}

/* `parse_storage_signed_url_keys`: file paths, each kept once; the files are read when the server starts. */
static bool read_storage_signed_url_keys(cfg_ctx_t *c, const femu_json_val_t *s) {
  const femu_json_val_t *v = member(s, "signedUrlKeys");
  if (v == NULL) return true;
  if (v->kind != FEMU_JSON_ARRAY) return cfg_fail(c, "storage.signedUrlKeys must be an array of file paths");
  if (v->u.array_val.count > FEMU_STORAGE_SIGNER_MAX_KEYS) {
    return cfg_fail(c, "storage.signedUrlKeys lists more than %u files", FEMU_STORAGE_SIGNER_MAX_KEYS);
  }
  for (size_t i = 0U; i < v->u.array_val.count; i++) {
    const femu_json_val_t *path = &v->u.array_val.items[i];
    if (path->kind != FEMU_JSON_STRING || path->u.str_val.len == 0U ||
        memchr(path->u.str_val.ptr, '\0', path->u.str_val.len) != NULL) {
      return cfg_fail(c, "storage.signedUrlKeys[%zu] must be a non-empty file path string", i);
    }
    femu_storage_settings_t *settings = storage_settings(c);
    if (settings == NULL || !femu_storage_settings_add(settings, FEMU_STORAGE_LIST_KEY_PATHS, path->u.str_val)) {
      return cfg_fail(c, "out of memory");
    }
  }
  if (v->u.array_val.count > 0U && c->cfg->profile.kind != FEMU_PROFILE_STRICT) {
    return cfg_fail(c, "storage.signedUrlKeys requires the strict profile");
  }
  return true;
}

static bool read_storage(cfg_ctx_t *c, const femu_json_val_t *root) {
  femu_profile_t *p = &c->cfg->profile;
  const femu_json_val_t *s = member(root, "storage");
  if (s == NULL) return true;
  if (s->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "storage must be an object, found %s", kind_phrase(s));
  /* inspect_json checks byte limits before buckets and their policies, regardless of document order. */
  const femu_json_val_t *max_object = member(s, "maxObjectBytes");
  if (max_object != NULL) {
    if (max_object->kind != FEMU_JSON_INT64 || max_object->u.int64_val < 1 ||
        (uint64_t)max_object->u.int64_val > FEMU_STORAGE_CONFIG_MAX_OBJECT_BYTES) {
      return cfg_fail(c, "storage.maxObjectBytes must be a whole number of bytes between 1 and 2143289343");
    }
    p->storage_max_object_bytes = (uint64_t)max_object->u.int64_val;
  }
  const femu_json_val_t *body_budget = member(s, "bufferedBodyBudgetBytes");
  if (body_budget != NULL) {
    if (body_budget->kind != FEMU_JSON_INT64 || body_budget->u.int64_val < 1 ||
        body_budget->u.int64_val > INT32_MAX) {
      return cfg_fail(c, "storage.bufferedBodyBudgetBytes must be a whole number of bytes between 1 and 2147483647");
    }
    p->storage_buffered_body_budget_bytes = (uint64_t)body_budget->u.int64_val;
  }
  const femu_json_val_t *max_stored = member(s, "maxStoredBytes");
  if (max_stored != NULL && femu_config_unsigned_number(max_stored, 1U, UINT64_MAX, &p->storage_max_stored_bytes) != FEMU_CONFIG_NUMBER_OK) {
    return cfg_fail(c, "storage.maxStoredBytes must be a whole number of bytes, at least 1");
  }
  const femu_json_val_t *spill = member(s, "spillObjectBytes");
  if (spill != NULL && femu_config_unsigned_number(spill, 1U, UINT64_MAX, &p->storage_spill_object_bytes) != FEMU_CONFIG_NUMBER_OK) {
    return cfg_fail(c, "storage.spillObjectBytes must be a whole number of bytes, at least 1");
  }
  if (!read_storage_buckets(c, s, "buckets", FEMU_STORAGE_LIST_BUCKETS) || !read_storage_default_bucket(c, s) ||
      !read_storage_buckets(c, s, "publicBuckets", FEMU_STORAGE_LIST_PUBLIC_BUCKETS) || !read_storage_cors(c, s) ||
      !read_storage_signed_url_keys(c, s)) {
    return false;
  }
  const femu_json_val_t *v = member(s, "undeclaredBuckets");
  if (v != NULL) {
    static const char *const k_modes[] = {"create", "warn", "refuse"};
    size_t mode = COUNT_OF(k_modes);
    for (size_t i = 0U; v->kind == FEMU_JSON_STRING && i < COUNT_OF(k_modes); i++) {
      if (femu_slice_eq(v->u.str_val, femu_slice_from_cstr(k_modes[i]))) mode = i;
    }
    if (mode == COUNT_OF(k_modes)) return cfg_fail(c, "storage.undeclaredBuckets must be \"create\", \"warn\" or \"refuse\"");
    /* The emulator profile creates every bucket on first use, as the official emulator does. */
    if (mode != 0U && p->kind != FEMU_PROFILE_STRICT) {
      return cfg_fail(c, "storage.undeclaredBuckets \"%s\" requires the strict profile", k_modes[mode]);
    }
    p->undeclared_buckets = (femu_undeclared_buckets_t)mode;
    p->explicit_keys |= 1U << (unsigned)FEMU_DEVDEF_STORAGE_UNDECLARED_BUCKETS;
  }
  if (!check_known(c, "storage", s, k_storage_keys, COUNT_OF(k_storage_keys))) return false;
  const femu_json_val_t *rules = member(s, "rules");
  if (rules != NULL && !read_path(c, "storage.rules", rules, c->cfg->storage_rules)) return false;
  static const char *const k_read[] = {"rules", "undeclaredBuckets", "buckets", "defaultBucket", "publicBuckets",
                                       "cors", "signedUrlKeys", "maxObjectBytes", "maxStoredBytes",
                                       "bufferedBodyBudgetBytes", "spillObjectBytes"};
  note_unimplemented(c, "storage", s, k_read, COUNT_OF(k_read));
  return true;
}

static bool read_functions_runner(cfg_ctx_t *c, const femu_json_val_t *runner) {
  const char *error = "functions.runner must be a non-empty array of strings";
  if (runner->kind != FEMU_JSON_ARRAY || runner->u.array_val.count == 0U) return cfg_fail(c, "%s", error);
  size_t count = runner->u.array_val.count;
  char **command = calloc(count + 1U, sizeof(*command));
  if (command == NULL) return cfg_fail(c, "out of memory reading functions.runner");
  c->cfg->functions_runner = command;
  for (size_t i = 0U; i < count; i++) {
    const femu_json_val_t *part = &runner->u.array_val.items[i];
    if (part->kind != FEMU_JSON_STRING) {
      return cfg_fail(c, "functions.runner[%zu] must be a string, found %s", i, kind_phrase(part));
    }
    femu_slice_t arg = part->u.str_val;
    if (arg.len != 0U && memchr(arg.ptr, 0, arg.len) != NULL) {
      return cfg_fail(c, "functions.runner cannot contain NUL bytes");
    }
    command[i] = malloc(arg.len + 1U);
    if (command[i] == NULL) return cfg_fail(c, "out of memory reading functions.runner");
    if (arg.len != 0U) memcpy(command[i], arg.ptr, arg.len);
    command[i][arg.len] = '\0';
  }
  return true;
}

static bool read_task_retry_mode(cfg_ctx_t *c, const femu_json_val_t *functions, const char *key,
                                 const char *alternative, femu_devdef_key_t option, bool *production) {
  const femu_json_val_t *value = member(functions, key);
  if (!value) return true;
  if (value->kind == FEMU_JSON_STRING && femu_slice_eq(value->u.str_val, femu_slice_from_cstr("production"))) {
    if (c->cfg->profile.kind != FEMU_PROFILE_STRICT)
      return cfg_fail(c, "functions.%s \"production\" requires the strict profile", key);
    *production = true;
  } else if (value->kind == FEMU_JSON_STRING && femu_slice_eq(value->u.str_val, femu_slice_from_cstr(alternative))) {
    *production = false;
  } else {
    return cfg_fail(c, "functions.%s must be \"%s\" or \"production\"", key, alternative);
  }
  c->cfg->profile.explicit_keys |= 1U << (unsigned)option;
  return true;
}

#include "femu_source_display.h"

static bool read_functions(cfg_ctx_t *c, const femu_json_val_t *root) {
  femu_profile_t *p = &c->cfg->profile;
  const femu_json_val_t *f = member(root, "functions");
  if (f == NULL) return true;
  if (f->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "functions must be an object, found %s", kind_phrase(f));
  if (!check_known(c, "functions", f, k_functions_keys, COUNT_OF(k_functions_keys))) return false;
  const femu_json_val_t *v = member(f, "taskNameReuse");
  if (v != NULL) {
    static const char *const k_modes[] = {"retained", "immediate", "production"};
    size_t mode = COUNT_OF(k_modes);
    for (size_t i = 0U; v->kind == FEMU_JSON_STRING && i < COUNT_OF(k_modes); i++) {
      if (femu_slice_eq(v->u.str_val, femu_slice_from_cstr(k_modes[i]))) mode = i;
    }
    if (mode == COUNT_OF(k_modes)) {
      return cfg_fail(c, "functions.taskNameReuse must be \"retained\", \"immediate\" or \"production\"");
    }
    if (mode == 2U && p->kind != FEMU_PROFILE_STRICT) {
      return cfg_fail(c, "functions.taskNameReuse \"production\" requires the strict profile");
    }
    p->functions_task_name_reuse = (femu_task_name_reuse_t)mode;
    p->explicit_keys |= 1U << (unsigned)FEMU_DEVDEF_FUNCTIONS_TASK_NAME_REUSE;
  }
  const femu_json_val_t *source = member(f, "source");
  if (source != NULL && !femu_source_from_document(c->inspection, source->kind == FEMU_JSON_STRING) &&
      !read_path(c, "functions.source", source, c->cfg->functions_source)) return false;
  const femu_json_val_t *manifest = member(f, "manifest");
  if (manifest != NULL) {
    if (manifest->kind != FEMU_JSON_STRING) {
      return cfg_fail(c, "functions.manifest must be a string, found %s", kind_phrase(manifest));
    }
    if (manifest->u.str_val.len != 0U &&
        !read_path(c, "functions.manifest", manifest, c->cfg->functions_manifest)) return false;
    c->cfg->has_functions_manifest = true;
  }
  const femu_json_val_t *abt = member(f, "authBlockingToken");
  if (abt != NULL) {
    bool prod = abt->kind == FEMU_JSON_STRING && femu_slice_eq(abt->u.str_val, femu_slice_from_cstr("production"));
    bool emu = abt->kind == FEMU_JSON_STRING && femu_slice_eq(abt->u.str_val, femu_slice_from_cstr("emulated"));
    if (!prod && !emu) {
      return cfg_fail(c, "functions.authBlockingToken must be \"emulated\" or \"production\"");
    }
    if (prod && c->cfg->profile.kind != FEMU_PROFILE_STRICT) {
      return cfg_fail(c, "functions.authBlockingToken \"production\" requires the strict profile");
    }
    p->functions_auth_blocking_token_production = prod;
    p->explicit_keys |= 1U << (unsigned)FEMU_DEVDEF_FUNCTIONS_AUTH_BLOCKING_TOKEN;
  }
  const femu_json_val_t *runner = member(f, "runner");
  if (runner != NULL && !read_functions_runner(c, runner)) return false;
  const femu_json_val_t *unserved = member(f, "unservedTriggers");
  if (unserved) {
    if (unserved->kind == FEMU_JSON_STRING && femu_slice_eq(unserved->u.str_val, femu_slice_from_cstr("report"))) {
      p->functions_report_unserved = true;
    } else if (unserved->kind != FEMU_JSON_STRING || !femu_slice_eq(unserved->u.str_val, femu_slice_from_cstr("refuse"))) {
      return cfg_fail(c, "functions.unservedTriggers must be \"refuse\" or \"report\"");
    }
  }
  const femu_json_val_t *isolation = member(f, "isolation");
  if (isolation != NULL) {
    bool dedicated = isolation->kind == FEMU_JSON_STRING &&
                     femu_slice_eq(isolation->u.str_val, femu_slice_from_cstr("function"));
    if (!dedicated && (isolation->kind != FEMU_JSON_STRING ||
                       !femu_slice_eq(isolation->u.str_val, femu_slice_from_cstr("codebase"))))
      return cfg_fail(c, "functions.isolation must be \"codebase\" or \"function\"");
    if (dedicated && runner != NULL)
      return cfg_fail(c, "functions.isolation \"function\" cannot be combined with functions.runner: "
                         "a custom runner command is started once per codebase");
    p->functions_isolation_function = dedicated;
    p->explicit_keys |= 1U << (unsigned)FEMU_DEVDEF_FUNCTIONS_ISOLATION;
  }
  const femu_json_val_t *clock = member(f, "clock");
  if (clock != NULL) {
    if (clock->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "functions.clock must be an object");
    for (size_t i = 0U; i < clock->u.object_val.count; ++i) {
      const femu_json_member_t *entry = &clock->u.object_val.members[i];
      const femu_json_val_t *mode = entry->value;
      bool use_virtual = mode->kind == FEMU_JSON_STRING &&
                         femu_slice_eq(mode->u.str_val, femu_slice_from_cstr("virtual"));
      if (!use_virtual && (mode->kind != FEMU_JSON_STRING ||
                           !femu_slice_eq(mode->u.str_val, femu_slice_from_cstr("real"))))
        return cfg_fail(c, "functions.clock.%.*s must be real or virtual", (int)entry->key.len, (const char *)entry->key.ptr);
      if (femu_slice_eq(entry->key, femu_slice_from_cstr("date"))) {
        c->cfg->functions_date_configured = true;
        c->cfg->functions_date_virtual = use_virtual;
      } else if (femu_slice_eq(entry->key, femu_slice_from_cstr("tasks"))) c->cfg->functions_tasks_virtual = use_virtual;
      else if (femu_slice_eq(entry->key, femu_slice_from_cstr("timers"))) c->cfg->functions_timers_virtual = use_virtual;
      else return cfg_fail(c, "unknown config key functions.clock.%.*s", (int)entry->key.len, (const char *)entry->key.ptr);
    }
    if (c->cfg->functions_timers_virtual && !c->cfg->functions_date_virtual)
      return cfg_fail(c, "virtual timers require virtual Date");
  }
  const femu_json_val_t *reuse = member(f, "taskNameReuse");
  if (reuse != NULL) {
    const char *invalid = "functions.taskNameReuse must be \"retained\", \"immediate\" or \"production\"";
    if (reuse->kind != FEMU_JSON_STRING) return cfg_fail(c, "%s", invalid);
    femu_slice_t value = reuse->u.str_val;
    if (femu_slice_eq(value, femu_slice_from_cstr("retained"))) c->cfg->functions_task_name_hold_ms = UINT64_MAX;
    else if (femu_slice_eq(value, femu_slice_from_cstr("immediate"))) c->cfg->functions_task_name_hold_ms = 0U;
    else if (femu_slice_eq(value, femu_slice_from_cstr("production"))) {
      if (c->cfg->profile.kind != FEMU_PROFILE_STRICT) {
        return cfg_fail(c, "functions.taskNameReuse \"production\" requires the strict profile");
      }
      c->cfg->functions_task_name_hold_ms = 3600000U;
    } else return cfg_fail(c, "%s", invalid);
    c->cfg->functions_task_name_hold_configured = true;
  }
  const femu_json_val_t *deadline = member(f, "taskDispatchDeadlineSeconds");
  if (deadline != NULL) {
    if (deadline->kind != FEMU_JSON_INT64 || deadline->u.int64_val < 15 || deadline->u.int64_val > 1800) {
      return cfg_fail(c, "functions.taskDispatchDeadlineSeconds must be an integer from 15 to 1800");
    }
    if (c->cfg->profile.kind != FEMU_PROFILE_STRICT) {
      return cfg_fail(c, "functions.taskDispatchDeadlineSeconds requires the strict profile (the emulator profile keeps the official emulator's deadline)");
    }
    c->cfg->functions_task_deadline_seconds = (uint32_t)deadline->u.int64_val;
    p->functions_task_dispatch_deadline_seconds = c->cfg->functions_task_deadline_seconds;
    p->explicit_keys |= 1U << (unsigned)FEMU_DEVDEF_FUNCTIONS_TASK_DISPATCH_DEADLINE_SECONDS;
  }
  if (!read_task_retry_mode(c, f, "taskRetryDefaults", "emulated", FEMU_DEVDEF_FUNCTIONS_TASK_RETRY_DEFAULTS,
                            &p->functions_task_retry_defaults_production) ||
      !read_task_retry_mode(c, f, "taskRetryBackoff", "declared", FEMU_DEVDEF_FUNCTIONS_TASK_RETRY_BACKOFF,
                            &p->functions_task_retry_backoff_production)) return false;
  static const char *const k_read[] = {"source", "manifest", "runner", "taskNameReuse", "clock", "taskDispatchDeadlineSeconds", "taskRetryDefaults",
                                      "unservedTriggers", "taskRetryBackoff", "maxGlobalConcurrency", "isolation", "authBlockingToken"};
  note_unimplemented(c, "functions", f, k_read, COUNT_OF(k_read));
  return true;
}

static bool read_events(cfg_ctx_t *c, const femu_json_val_t *root) {
  c->cfg->events_max_attempts = 4U;
  const femu_json_val_t *ev = member(root, "events");
  if (ev == NULL) return true;
  if (ev->kind != FEMU_JSON_OBJECT) {
    return cfg_fail(c, "events must be an object, found %s", kind_phrase(ev));
  }
  if (!check_known(c, "events", ev, k_events_keys, COUNT_OF(k_events_keys))) return false;
  const femu_json_val_t *delivery = member(ev, "delivery");
  if (delivery != NULL) {
    if (delivery->kind != FEMU_JSON_STRING) {
      return cfg_fail(c,
                      "events.delivery must be a string (one of \"exactly-once-test\", \"at-least-once\", "
                      "\"chaos\"), found %s",
                      kind_phrase(delivery));
    }
    if (!femu_slice_eq(delivery->u.str_val, femu_slice_from_cstr("exactly-once-test"))) {
      char quoted[160];
      debug_quote(delivery->u.str_val, quoted, sizeof(quoted));
      return cfg_fail(c, "events.delivery %s is declared but not implemented; use \"exactly-once-test\"", quoted);
    }
  }
  const femu_json_val_t *ma = member(ev, "maxAttempts");
  if (ma != NULL) {
    uint64_t raw = 0U;
    if (!read_schema_number(c, ma, "events", "maxAttempts", 1U, UINT64_MAX, &raw)) return false;
    c->cfg->events_max_attempts = femu_events_max_attempts_clamp(raw);
  }
  return true;
}

/* `auth.apiKeys` (config.rs 6850-6872): a non-empty array of non-empty `[A-Za-z0-9._-]` strings. */
static bool read_auth_api_keys(cfg_ctx_t *c, const femu_json_val_t *v) {
  femu_profile_t *p = &c->cfg->profile;
  if (v->kind != FEMU_JSON_ARRAY || v->u.array_val.count == 0U) {
    return cfg_fail(c, "auth.apiKeys must be a non-empty array of keys");
  }
  size_t count = v->u.array_val.count;
  femu_arena_t *arena = auth_arena(c);
  femu_slice_t *keys = arena != NULL ? (femu_slice_t *)femu_arena_alloc(arena, count * sizeof(*keys)) : NULL;
  if (keys == NULL) return cfg_fail(c, "out of memory");
  for (size_t i = 0U; i < count; i++) {
    const femu_json_val_t *k = &v->u.array_val.items[i];
    bool ok = k->kind == FEMU_JSON_STRING && k->u.str_val.len > 0U;
    for (size_t j = 0U; ok && j < k->u.str_val.len; j++) {
      uint8_t ch = k->u.str_val.ptr[j];
      ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '.' ||
           ch == '_' || ch == '-';
    }
    if (!ok) return cfg_fail(c, "auth.apiKeys entries must be non-empty strings of [A-Za-z0-9._-]");
    if (!auth_copy(c, k->u.str_val, &keys[i])) return cfg_fail(c, "out of memory");
  }
  p->auth_api_keys = keys;
  p->auth_api_key_count = count;
  return true;
}

/* The project of a service-account address (`service_account_project`, custom_token.rs 70-77):
 * `name@<project>.iam.gserviceaccount.com` or `<project>@appspot.gserviceaccount.com`. */
static bool service_account_address(femu_slice_t address) {
  const uint8_t *at = address.len > 0U ? (const uint8_t *)memchr(address.ptr, '@', address.len) : NULL;
  if (at == NULL) return false;
  size_t local = (size_t)(at - address.ptr);
  femu_slice_t domain = femu_slice_from_bytes(at + 1U, address.len - local - 1U);
  static const char kIam[] = ".iam.gserviceaccount.com";
  size_t iam = sizeof(kIam) - 1U;
  if (domain.len > iam && memcmp(domain.ptr + domain.len - iam, kIam, iam) == 0) return true;
  return local > 0U && femu_slice_eq(domain, femu_slice_from_cstr("appspot.gserviceaccount.com"));
}

/* Preserve the diagnostic for invalid components even when the modulus is also too short. */
static const char *auth_rsa_key_error(femu_slice_t n, femu_slice_t e) {
  /* rsa 0.9.10 limits normalized components to 4096 and 33 bits respectively. */
  if (n.len > 512U || e.len > 5U || (e.len == 5U && e.ptr[0] > 1U)) return "an RSA public key is not valid";
  if (femu_rsa_public_key_valid(n, e)) return NULL;
  if (n.len != 0U && (n.ptr[n.len - 1U] & 1U) != 0U && e.len != 0U && (e.len > 1U || e.ptr[0] >= 3U) &&
      (n.len < FEMU_RSA2048_BYTES || (n.len == FEMU_RSA2048_BYTES && n.ptr[0] < 0x80U))) {
    return "every RSA key must be at least 2048 bits";
  }
  return "an RSA public key is not valid";
}

/* One JWK of a signer (`parse_jwk`, custom_token.rs 176-200). */
static bool read_signer_key(cfg_ctx_t *c, femu_slice_t account, const femu_json_val_t *key,
                            femu_profile_signer_key_t *out, femu_arena_t *scratch) {
  char who[160];
  snprintf(who, sizeof(who), "%.*s", (int)(account.len < 120U ? account.len : 120U), (const char *)account.ptr);
  const femu_json_val_t *kty = key->kind == FEMU_JSON_OBJECT ? member(key, "kty") : NULL;
  if (kty == NULL || kty->kind != FEMU_JSON_STRING || !femu_slice_eq(kty->u.str_val, femu_slice_from_cstr("RSA"))) {
    return cfg_fail(c, "auth.customTokenSigners: %s: every key must have kty RSA", who);
  }
  const femu_json_val_t *alg = member(key, "alg");
  if (alg != NULL && alg->kind == FEMU_JSON_STRING && !femu_slice_eq(alg->u.str_val, femu_slice_from_cstr("RS256"))) {
    return cfg_fail(c, "auth.customTokenSigners: %s: every key must be an RS256 key", who);
  }
  femu_slice_t parts[2];
  static const char *const kNames[2] = {"n", "e"};
  for (size_t i = 0U; i < 2U; i++) {
    const femu_json_val_t *v = member(key, kNames[i]);
    if (v == NULL || v->kind != FEMU_JSON_STRING ||
        femu_base64url_decode_ex(v->u.str_val, false, scratch, &parts[i]) != FEMU_CRYPTO_OK || parts[i].len == 0U) {
      return cfg_fail(c, "auth.customTokenSigners: %s: every key needs a base64url %s", who, kNames[i]);
    }
    while (parts[i].len > 0U && parts[i].ptr[0] == 0U) parts[i] = femu_slice_from_bytes(parts[i].ptr + 1U, parts[i].len - 1U);
  }
  femu_slice_t n = parts[0], e = parts[1];
  const char *error = auth_rsa_key_error(n, e);
  if (error != NULL) return cfg_fail(c, "auth.customTokenSigners: %s: %s", who, error);
  if (!auth_copy(c, n, &out->n_be) || !auth_copy(c, e, &out->e_be)) return cfg_fail(c, "out of memory");
  const femu_json_val_t *kid = member(key, "kid");
  femu_slice_t kid_text = kid != NULL && kid->kind == FEMU_JSON_STRING ? kid->u.str_val : femu_slice_from_cstr("");
  if (!auth_copy(c, account, &out->service_account) || !auth_copy(c, kid_text, &out->kid)) {
    return cfg_fail(c, "out of memory");
  }
  return true;
}

/* `auth.customTokenSigners` (`CustomTokenTrust::from_jwks`, custom_token.rs 85-104):
 * `{"<service account>": {"keys": [<RSA JWK>, ...]}}`. */
static bool read_custom_token_signers(cfg_ctx_t *c, const femu_json_val_t *v, femu_arena_t *scratch) {
  femu_profile_t *p = &c->cfg->profile;
  if (v->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "auth.customTokenSigners must be an object");
  size_t total = 0U;
  for (size_t i = 0U; i < v->u.object_val.count; i++) {
    femu_slice_t account = v->u.object_val.members[i].key;
    if (!service_account_address(account)) {
      char quoted[160];
      debug_quote(account, quoted, sizeof(quoted));
      return cfg_fail(c, "auth.customTokenSigners: %s is not a service-account address", quoted);
    }
    const femu_json_val_t *jwks = v->u.object_val.members[i].value;
    const femu_json_val_t *keys = jwks->kind == FEMU_JSON_OBJECT ? member(jwks, "keys") : NULL;
    if (keys == NULL || keys->kind != FEMU_JSON_ARRAY || keys->u.array_val.count == 0U) {
      return cfg_fail(c, "auth.customTokenSigners: %.*s: expected a JWK set with at least one key",
                      (int)(account.len < 120U ? account.len : 120U), (const char *)account.ptr);
    }
    total += keys->u.array_val.count;
  }
  femu_arena_t *arena = auth_arena(c);
  femu_profile_signer_key_t *out =
      arena != NULL ? (femu_profile_signer_key_t *)femu_arena_alloc(arena, (total + 1U) * sizeof(*out)) : NULL;
  if (out == NULL) return cfg_fail(c, "out of memory");
  size_t n = 0U;
  for (size_t i = 0U; i < v->u.object_val.count; i++) {
    const femu_json_val_t *keys = member(v->u.object_val.members[i].value, "keys");
    for (size_t k = 0U; k < keys->u.array_val.count; k++) {
      if (!read_signer_key(c, v->u.object_val.members[i].key, &keys->u.array_val.items[k], &out[n++], scratch)) {
        return false;
      }
    }
  }
  p->auth_custom_token_signers = out;
  p->auth_custom_token_signer_count = n;
  return true;
}



/* `valid_issuer` (idp_signers.rs 300-305): `https://`, a non-empty host, no query, fragment or white space. */
static bool idp_https_url(femu_slice_t s) {
  static const char kScheme[] = "https://";
  size_t p = sizeof(kScheme) - 1U;
  if (s.len <= p || memcmp(s.ptr, kScheme, p) != 0 || s.ptr[p] == '/') return false;
  for (size_t i = p; i < s.len; i++) {
    uint8_t ch = s.ptr[i];
    /* Rust's `char::is_whitespace` over ASCII; a non-ASCII space is let through (an issuer is compared exactly). */
    if (ch == '?' || ch == '#' || ch == ' ' || (ch >= 0x09U && ch <= 0x0DU)) return false;
  }
  return true;
}

/* `valid_scopes` (idp_signers.rs 280-298): 1 to 32 scopes of 1 to 128 letters, digits and `._:/-`. */
static bool read_idp_scopes(cfg_ctx_t *c, const femu_json_val_t *v, femu_profile_idp_issuer_t *out) {
  if (v->kind != FEMU_JSON_ARRAY || v->u.array_val.count == 0U || v->u.array_val.count > 32U) return false;
  femu_arena_t *arena = auth_arena(c);
  femu_slice_t *scopes =
      arena != NULL ? (femu_slice_t *)femu_arena_alloc(arena, v->u.array_val.count * sizeof(*scopes)) : NULL;
  if (scopes == NULL) return false;
  for (size_t i = 0U; i < v->u.array_val.count; i++) {
    const femu_json_val_t *s = &v->u.array_val.items[i];
    if (s->kind != FEMU_JSON_STRING || s->u.str_val.len == 0U || s->u.str_val.len > 128U) return false;
    for (size_t j = 0U; j < s->u.str_val.len; j++) {
      uint8_t ch = s->u.str_val.ptr[j];
      bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '.' ||
                ch == '_' || ch == ':' || ch == '/' || ch == '-';
      if (!ok) return false;
    }
    if (!auth_copy(c, s->u.str_val, &scopes[i])) return false;
  }
  out->scopes = scopes;
  out->scope_count = v->u.array_val.count;
  out->has_scopes = true;
  return true;
}

/* One key of an issuer (`IdpSignerTrust::from_jwks` 47-70, `check_signing_key` 258-276, custom_token.rs
 * `parse_jwk` 172-200), in the reference's order. */
static bool read_idp_key(cfg_ctx_t *c, femu_slice_t issuer, const femu_json_val_t *key, femu_profile_idp_key_t *out,
                         femu_arena_t *scratch) {
  int il = (int)(issuer.len < 120U ? issuer.len : 120U);
  const char *ip = (const char *)issuer.ptr;
  static const char *const kPrivate[] = {"d", "p", "q", "dp", "dq", "qi", "oth", "k"};
  if (key->kind == FEMU_JSON_OBJECT) {
    for (size_t i = 0U; i < COUNT_OF(kPrivate); i++) {
      if (member(key, kPrivate[i]) != NULL) return cfg_fail(c, "auth.idpSigners: %.*s: a key carries private members", il, ip);
    }
  }
  static const char *const kFields[3] = {"kty", "alg", "use"};
  static const char *const kValues[3] = {"RSA", "RS256", "sig"};
  static const char *const kMessages[3] = {"every key must have kty RSA", "every key must have alg RS256",
                                           "every key must have use sig"};
  for (size_t i = 0U; i < 3U; i++) {
    const femu_json_val_t *f = key->kind == FEMU_JSON_OBJECT ? member(key, kFields[i]) : NULL;
    if (f == NULL || f->kind != FEMU_JSON_STRING || !femu_slice_eq(f->u.str_val, femu_slice_from_cstr(kValues[i]))) {
      return cfg_fail(c, "auth.idpSigners: %.*s: %s", il, ip, kMessages[i]);
    }
  }
  const femu_json_val_t *nv = member(key, "n");
  const femu_json_val_t *ev = member(key, "e");
  if ((nv != NULL && nv->kind == FEMU_JSON_STRING && nv->u.str_val.len > 1366U) ||
      (ev != NULL && ev->kind == FEMU_JSON_STRING && ev->u.str_val.len > 8U)) {
    return cfg_fail(c, "auth.idpSigners: %.*s: a key's modulus or exponent is too long", il, ip);
  }
  femu_slice_t parts[2];
  const femu_json_val_t *vals[2] = {nv, ev};
  static const char *const kNames[2] = {"n", "e"};
  for (size_t i = 0U; i < 2U; i++) {
    if (vals[i] == NULL || vals[i]->kind != FEMU_JSON_STRING ||
        femu_base64url_decode_ex(vals[i]->u.str_val, false, scratch, &parts[i]) != FEMU_CRYPTO_OK || parts[i].len == 0U) {
      return cfg_fail(c, "auth.idpSigners: %.*s: every key needs a base64url %s", il, ip, kNames[i]);
    }
    while (parts[i].len > 0U && parts[i].ptr[0] == 0U) parts[i] = femu_slice_from_bytes(parts[i].ptr + 1U, parts[i].len - 1U);
  }
  femu_slice_t n = parts[0], e = parts[1];
  const char *error = auth_rsa_key_error(n, e);
  if (error != NULL) return cfg_fail(c, "auth.idpSigners: %.*s: %s", il, ip, error);
  const femu_json_val_t *kid = member(key, "kid");
  if (kid == NULL || kid->kind != FEMU_JSON_STRING || kid->u.str_val.len == 0U) {
    return cfg_fail(c, "auth.idpSigners: %.*s: every key needs a kid", il, ip);
  }
  if (!auth_copy(c, n, &out->n_be) || !auth_copy(c, e, &out->e_be)) return cfg_fail(c, "out of memory");
  if (!auth_copy(c, issuer, &out->issuer) || !auth_copy(c, kid->u.str_val, &out->kid)) return cfg_fail(c, "out of memory");
  return true;
}

/* `auth.idpSigners` (`IdpSignerTrust::from_jwks`, idp_signers.rs 37-103; config.rs 6906-6911):
 * `{"<https issuer>": {"keys": [<RS256 public JWK with a kid>, ...], "authorization_endpoint"?: "<https URL>",
 * "scopes_supported"?: ["<scope>", ...]}}`, each issuer judged whole before the next, in key order. */
static bool read_idp_signers(cfg_ctx_t *c, const femu_json_val_t *v, femu_arena_t *scratch) {
  femu_profile_t *p = &c->cfg->profile;
  if (v->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "auth.idpSigners must be an object");
  size_t total = 0U;
  for (size_t i = 0U; i < v->u.object_val.count; i++) {
    const femu_json_val_t *jwks = v->u.object_val.members[i].value;
    const femu_json_val_t *keys = jwks->kind == FEMU_JSON_OBJECT ? member(jwks, "keys") : NULL;
    if (keys != NULL && keys->kind == FEMU_JSON_ARRAY) total += keys->u.array_val.count;
  }
  femu_arena_t *arena = auth_arena(c);
  size_t issuers = v->u.object_val.count;
  femu_profile_idp_issuer_t *out_issuers =
      arena != NULL ? (femu_profile_idp_issuer_t *)femu_arena_alloc(arena, (issuers + 1U) * sizeof(*out_issuers)) : NULL;
  femu_profile_idp_key_t *out_keys =
      arena != NULL ? (femu_profile_idp_key_t *)femu_arena_alloc(arena, (total + 1U) * sizeof(*out_keys)) : NULL;
  if (out_issuers == NULL || out_keys == NULL) return cfg_fail(c, "out of memory");
  size_t nk = 0U;
  for (size_t i = 0U; i < issuers; i++) {
    femu_slice_t issuer = v->u.object_val.members[i].key;
    int il = (int)(issuer.len < 120U ? issuer.len : 120U);
    const char *ip = (const char *)issuer.ptr;
    if (!idp_https_url(issuer)) {
      char quoted[160];
      debug_quote(issuer, quoted, sizeof(quoted));
      return cfg_fail(c, "auth.idpSigners: %s is not an https issuer URL without a query or fragment", quoted);
    }
    const femu_json_val_t *jwks = v->u.object_val.members[i].value;
    const femu_json_val_t *keys = jwks->kind == FEMU_JSON_OBJECT ? member(jwks, "keys") : NULL;
    if (keys == NULL || keys->kind != FEMU_JSON_ARRAY || keys->u.array_val.count == 0U) {
      return cfg_fail(c, "auth.idpSigners: %.*s: expected a JWK set with at least one key", il, ip);
    }
    size_t first = nk;
    for (size_t k = 0U; k < keys->u.array_val.count; k++) {
      if (!read_idp_key(c, issuer, &keys->u.array_val.items[k], &out_keys[nk], scratch)) return false;
      for (size_t j = first; j < nk; j++) {
        if (femu_slice_eq(out_keys[j].kid, out_keys[nk].kid)) {
          return cfg_fail(c, "auth.idpSigners: %.*s: the kid %.*s is repeated", il, ip,
                          (int)(out_keys[nk].kid.len < 120U ? out_keys[nk].kid.len : 120U),
                          (const char *)out_keys[nk].kid.ptr);
        }
      }
      nk++;
    }
    femu_profile_idp_issuer_t *is = &out_issuers[i];
    memset(is, 0, sizeof(*is));
    if (!auth_copy(c, issuer, &is->issuer)) return cfg_fail(c, "out of memory");
    const femu_json_val_t *endpoint = member(jwks, "authorization_endpoint");
    if (endpoint != NULL) {
      if (endpoint->kind != FEMU_JSON_STRING || !idp_https_url(endpoint->u.str_val)) {
        return cfg_fail(c, "auth.idpSigners: %.*s: authorization_endpoint must be an https URL without a query or "
                           "fragment", il, ip);
      }
      if (!auth_copy(c, endpoint->u.str_val, &is->authorization_endpoint)) return cfg_fail(c, "out of memory");
    }
    const femu_json_val_t *scopes = member(jwks, "scopes_supported");
    if (scopes != NULL && !read_idp_scopes(c, scopes, is)) {
      return cfg_fail(c, "auth.idpSigners: %.*s: scopes_supported must list 1 to 32 scopes of 1 to 128 letters, "
                         "digits and ._:/-", il, ip);
    }
  }
  p->auth_idp_issuers = out_issuers;
  p->auth_idp_issuer_count = issuers;
  p->auth_idp_keys = out_keys;
  p->auth_idp_key_count = nk;
  return true;
}

/* `parse_idp_assertions` (config.rs 5333-5372), read after `auth.idpSigners`: under the strict profile the keys
 * select signed assertions when the key is absent, and an explicit `fixture` beside them is refused; `signed`
 * requires the strict profile. */
static bool read_idp_assertions(cfg_ctx_t *c, const femu_json_val_t *a, bool has_signers) {
  femu_profile_t *p = &c->cfg->profile;
  bool strict = p->kind == FEMU_PROFILE_STRICT;
  const femu_json_val_t *v = member(a, "idpAssertions");
  if (v == NULL) {
    if (strict && has_signers) {
      p->auth_idp_assertions_signed = true;
      p->auth_idp_assertions_from_signers = true;
    }
    return true;
  }
  unsigned mode = two_way(v, "fixture", "signed");
  if (mode == 2U) return cfg_fail(c, "auth.idpAssertions must be \"fixture\" or \"signed\"");
  if (mode == 1U && !strict) return cfg_fail(c, "auth.idpAssertions \"signed\" requires the strict profile");
  if (mode == 0U && strict && has_signers) return cfg_fail(c, "auth.idpSigners requires auth.idpAssertions \"signed\"");
  p->auth_idp_assertions_signed = mode == 1U;
  p->explicit_keys |= 1U << (unsigned)FEMU_DEVDEF_AUTH_IDP_ASSERTIONS;
  return true;
}

static bool read_auth_signin_flag(cfg_ctx_t *c, const femu_json_val_t *obj, const char *section, const char *key,
                                  femu_tristate_t *out) {
  if (obj == NULL) return true;
  const femu_json_val_t *v = member(obj, key);
  if (v == NULL) return true;
  if (v->kind != FEMU_JSON_BOOL) return cfg_fail(c, "%s.%s must be a boolean", section, key);
  *out = v->u.bool_val ? FEMU_TRISTATE_TRUE : FEMU_TRISTATE_FALSE;
  return true;
}

static bool read_auth_signin_member(cfg_ctx_t *c, const femu_json_val_t *sign_in, const char *name,
                                    const char *const *keys, size_t count, const femu_json_val_t **out) {
  *out = NULL;
  const femu_json_val_t *v = member(sign_in, name);
  if (v == NULL) return true;
  char section[64];
  snprintf(section, sizeof(section), "auth.signIn.%s", name);
  if (v->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "%s must be an object", section);
  if (!check_known(c, section, v, keys, count)) return false;
  *out = v;
  return true;
}

static bool read_auth_project_switches(cfg_ctx_t *c, const femu_json_val_t *auth, femu_profile_t *profile) {
  const femu_json_val_t *client = member(auth, "client");
  if (client != NULL) {
    static const char *const client_keys[] = {"permissions"};
    if (client->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "auth.client must be an object");
    if (!check_known(c, "auth.client", client, client_keys, COUNT_OF(client_keys))) return false;
    const femu_json_val_t *permissions = member(client, "permissions");
    if (permissions != NULL) {
      static const char *const permission_keys[] = {"disabledUserSignup", "disabledUserDeletion"};
      if (permissions->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "auth.client.permissions must be an object");
      if (!check_known(c, "auth.client.permissions", permissions, permission_keys, COUNT_OF(permission_keys))) return false;
      const femu_json_val_t *signup = member(permissions, "disabledUserSignup");
      const femu_json_val_t *deletion = member(permissions, "disabledUserDeletion");
      if (signup != NULL && signup->kind != FEMU_JSON_BOOL) return cfg_fail(c, "auth.client.permissions.disabledUserSignup must be a boolean");
      if (deletion != NULL && deletion->kind != FEMU_JSON_BOOL) return cfg_fail(c, "auth.client.permissions.disabledUserDeletion must be a boolean");
      profile->auth_client_permissions_explicit = true;
      profile->auth_disable_user_signup = signup != NULL && signup->u.bool_val;
      profile->auth_disable_user_deletion = deletion != NULL && deletion->u.bool_val;
    }
  }
  const femu_json_val_t *sign_in = member(auth, "signIn");
  if (sign_in != NULL) {
    static const char *const keys[] = {"allowDuplicateEmails", "email", "anonymous", "phoneNumber"};
    if (sign_in->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "auth.signIn must be an object");
    if (!check_known(c, "auth.signIn", sign_in, keys, COUNT_OF(keys))) return false;
    static const char *const email_keys[] = {"enabled", "passwordRequired"};
    static const char *const anon_keys[] = {"enabled"};
    static const char *const phone_keys[] = {"enabled", "testPhoneNumbers"};
    const femu_json_val_t *email = NULL, *anon = NULL, *phone = NULL;
    if (!read_auth_signin_member(c, sign_in, "email", email_keys, COUNT_OF(email_keys), &email) ||
        !read_auth_signin_member(c, sign_in, "anonymous", anon_keys, COUNT_OF(anon_keys), &anon) ||
        !read_auth_signin_member(c, sign_in, "phoneNumber", phone_keys, COUNT_OF(phone_keys), &phone)) {
      return false;
    }
    if (phone != NULL) {
      const femu_json_val_t *numbers = member(phone, "testPhoneNumbers");
      if (numbers != NULL) {
        static const char k_path[] = "auth.signIn.phoneNumber.testPhoneNumbers";
        if (numbers->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "%s must be an object", k_path);
        if (!femu_auth_test_phone_count_ok(numbers->u.object_val.count)) {
          return cfg_fail(c, "%s holds at most ten numbers", k_path);
        }
        profile->auth_signin_test_phones_present = true;
        profile->auth_signin_test_phone_count = 0U;
        for (size_t i = 0U; i < numbers->u.object_val.count; i++) {
          femu_slice_t num = numbers->u.object_val.members[i].key;
          const femu_json_val_t *code = numbers->u.object_val.members[i].value;
          if (!femu_auth_e164_valid(num.ptr, num.len)) {
            return cfg_fail_text(c, "auth.signIn.phoneNumber.testPhoneNumbers: ", num, " is not an E.164 number");
          }
          if (code->kind != FEMU_JSON_STRING) {
            return cfg_fail_text(c, "auth.signIn.phoneNumber.testPhoneNumbers: the code of ", num, " is not text");
          }
          femu_auth_test_phone_t *dst = &profile->auth_signin_test_phones[profile->auth_signin_test_phone_count++];
          memcpy(dst->phone, num.ptr, num.len);
          dst->phone[num.len] = '\0';
          if (!auth_copy(c, code->u.str_val, &dst->code)) return cfg_fail(c, "out of memory");
        }
      }
    }
    if (!read_auth_signin_flag(c, email, "auth.signIn.email", "enabled", &profile->auth_signin_email_enabled) ||
        !read_auth_signin_flag(c, email, "auth.signIn.email", "passwordRequired", &profile->auth_signin_password_required) ||
        !read_auth_signin_flag(c, anon, "auth.signIn.anonymous", "enabled", &profile->auth_signin_anonymous_enabled) ||
        !read_auth_signin_flag(c, phone, "auth.signIn.phoneNumber", "enabled", &profile->auth_signin_phone_enabled)) {
      return false;
    }
    const femu_json_val_t *duplicate = member(sign_in, "allowDuplicateEmails");
    if (duplicate != NULL) {
      if (duplicate->kind != FEMU_JSON_BOOL) return cfg_fail(c, "auth.signIn.allowDuplicateEmails must be a boolean");
      profile->auth_duplicate_emails_configured = duplicate->u.bool_val ? FEMU_TRISTATE_TRUE : FEMU_TRISTATE_FALSE;
    }
  }
  return true;
}

static bool read_auth_pw_policy_obj(cfg_ctx_t *c, const femu_json_val_t *policy, const char *path,
                                    femu_auth_pw_policy_t *out) {
  if (policy->kind != FEMU_JSON_OBJECT) {
    return cfg_fail(c, "%s must be an object", path);
  }
  static const char *const k_policy_keys[] = {"enforcementState", "forceUpgradeOnSignin", "constraints"};
  if (!check_known(c, path, policy, k_policy_keys, COUNT_OF(k_policy_keys))) return false;
  const femu_json_val_t *state = member(policy, "enforcementState");
  if (state == NULL || state->kind != FEMU_JSON_STRING ||
      (!femu_slice_eq(state->u.str_val, femu_slice_from_cstr("OFF")) &&
       !femu_slice_eq(state->u.str_val, femu_slice_from_cstr("ENFORCE")))) {
    return cfg_fail(c, "%s.enforcementState must be OFF or ENFORCE", path);
  }
  bool enforce = femu_slice_eq(state->u.str_val, femu_slice_from_cstr("ENFORCE"));
  bool force_upgrade = false;
  const femu_json_val_t *fu = member(policy, "forceUpgradeOnSignin");
  if (fu != NULL) {
    if (fu->kind != FEMU_JSON_BOOL) return cfg_fail(c, "%s.forceUpgradeOnSignin must be a boolean", path);
    force_upgrade = fu->u.bool_val;
  }
  uint32_t min_len = 6U;
  bool has_max = false;
  uint32_t max_len = 0U;
  bool req_upper = false, req_lower = false, req_num = false, req_non_alnum = false;
  const femu_json_val_t *cons = member(policy, "constraints");
  if (cons != NULL) {
    char cpath[192];
    (void)snprintf(cpath, sizeof(cpath), "%s.constraints", path);
    if (cons->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "%s must be an object", cpath);
    static const char *const k_cons_keys[] = {"minLength", "maxLength", "requireUppercase", "requireLowercase",
                                              "requireNumeric", "requireNonAlphanumeric"};
    if (!check_known(c, cpath, cons, k_cons_keys, COUNT_OF(k_cons_keys))) return false;
    const femu_json_val_t *v_min = member(cons, "minLength");
    if (v_min != NULL) {
      if (v_min->kind != FEMU_JSON_INT64 || v_min->u.int64_val < 0 || v_min->u.int64_val > (int64_t)UINT32_MAX) {
        return cfg_fail(c, "%s.minLength must be an integer", cpath);
      }
      min_len = (uint32_t)v_min->u.int64_val;
    }
    if (!femu_auth_password_min_len_ok(min_len)) {
      return cfg_fail(c, "%s.minLength must be between 6 and 30", cpath);
    }
    const femu_json_val_t *v_max = member(cons, "maxLength");
    if (v_max != NULL && v_max->kind != FEMU_JSON_NULL) {
      if (v_max->kind != FEMU_JSON_INT64 || v_max->u.int64_val < 0 || v_max->u.int64_val > (int64_t)UINT32_MAX) {
        return cfg_fail(c, "%s.maxLength must be an integer or null", cpath);
      }
      has_max = true;
      max_len = (uint32_t)v_max->u.int64_val;
      if (!femu_auth_password_max_len_ok(min_len, max_len)) {
        return cfg_fail(c, "%s.maxLength must be between minLength and 4096", cpath);
      }
    }
    struct {
      const char *name;
      bool *dst;
    } flags[] = {
        {"requireUppercase", &req_upper},
        {"requireLowercase", &req_lower},
        {"requireNumeric", &req_num},
        {"requireNonAlphanumeric", &req_non_alnum},
    };
    for (size_t i = 0U; i < COUNT_OF(flags); i++) {
      const femu_json_val_t *fv = member(cons, flags[i].name);
      if (fv != NULL) {
        if (fv->kind != FEMU_JSON_BOOL) {
          return cfg_fail(c, "%s.%s must be a boolean", cpath, flags[i].name);
        }
        *flags[i].dst = fv->u.bool_val;
      }
    }
  }
  out->enforce = enforce;
  out->force_upgrade = force_upgrade;
  out->min_length = min_len;
  out->has_max_length = has_max;
  out->max_length = max_len;
  out->require_upper = req_upper;
  out->require_lower = req_lower;
  out->require_numeric = req_num;
  out->require_non_alnum = req_non_alnum;
  return true;
}

static bool read_auth_password_policy(cfg_ctx_t *c, const femu_json_val_t *policy, femu_profile_t *p) {
  if (policy->kind == FEMU_JSON_NULL) {
    return cfg_fail(c, "auth.passwordPolicy must be an object when specified");
  }
  femu_auth_pw_policy_t pol;
  if (!read_auth_pw_policy_obj(c, policy, "auth.passwordPolicy", &pol)) return false;
  p->auth_password_policy_present = true;
  p->auth_password_policy_enforce = pol.enforce;
  p->auth_password_policy_force_upgrade = pol.force_upgrade;
  p->auth_password_policy_min_length = pol.min_length;
  p->auth_password_policy_has_max_length = pol.has_max_length;
  p->auth_password_policy_max_length = pol.max_length;
  p->auth_password_policy_require_upper = pol.require_upper;
  p->auth_password_policy_require_lower = pol.require_lower;
  p->auth_password_policy_require_numeric = pol.require_numeric;
  p->auth_password_policy_require_non_alnum = pol.require_non_alnum;
  return true;
}

static bool valid_override_ns_id(cfg_ctx_t *c, femu_slice_t s, const char *path) {
  if (s.len == 0U) return cfg_fail(c, "%s must be a non-empty project or tenant ID", path);
  for (size_t i = 0U; i < s.len; i++) {
    if (!femu_auth_override_id_byte_ok(s.ptr[i])) {
      return cfg_fail(c, "%s must be a non-empty project or tenant ID", path);
    }
  }
  return true;
}

static bool read_auth_config_overrides(cfg_ctx_t *c, const femu_json_val_t *v, femu_profile_t *p,
                                       femu_slice_t default_project) {
  if (v->kind != FEMU_JSON_ARRAY) return cfg_fail(c, "auth.configOverrides must be an array");
  size_t count = v->u.array_val.count;
  if (count == 0U) {
    p->auth_config_overrides = NULL;
    p->auth_config_override_count = 0U;
    return true;
  }
  femu_arena_t *arena = auth_arena(c);
  femu_auth_config_override_t *rows =
      arena != NULL ? (femu_auth_config_override_t *)femu_arena_alloc(arena, count * sizeof(*rows)) : NULL;
  if (rows == NULL) return cfg_fail(c, "out of memory");
  static const char *const k_entry_keys[] = {"projectId", "tenantId", "config"};
  static const char *const k_cfg_keys[] = {"client", "improvedEmailPrivacy"};
  static const char *const k_client_keys[] = {"permissions"};
  static const char *const k_perm_keys[] = {"disabledUserSignup", "disabledUserDeletion"};
  for (size_t i = 0U; i < count; i++) {
    char epath[96];
    (void)snprintf(epath, sizeof(epath), "auth.configOverrides[%zu]", i);
    const femu_json_val_t *entry = &v->u.array_val.items[i];
    if (entry->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "%s must be an object", epath);
    if (!check_known(c, epath, entry, k_entry_keys, COUNT_OF(k_entry_keys))) return false;
    const femu_json_val_t *jp = member(entry, "projectId");
    if (jp == NULL || jp->kind != FEMU_JSON_STRING) return cfg_fail(c, "%s.projectId must be a string", epath);
    char ppath[128];
    (void)snprintf(ppath, sizeof(ppath), "%s.projectId", epath);
    if (!valid_override_ns_id(c, jp->u.str_val, ppath)) return false;
    femu_slice_t tenant_id = femu_slice_from_bytes(NULL, 0U);
    const femu_json_val_t *jt = member(entry, "tenantId");
    if (jt != NULL) {
      if (jt->kind != FEMU_JSON_STRING) return cfg_fail(c, "%s.tenantId must be a non-empty string", epath);
      char tpath[128];
      (void)snprintf(tpath, sizeof(tpath), "%s.tenantId", epath);
      if (!valid_override_ns_id(c, jt->u.str_val, tpath)) return false;
      tenant_id = jt->u.str_val;
    }
    for (size_t j = 0U; j < i; j++) {
      if (femu_slice_eq(rows[j].project_id, jp->u.str_val) && femu_slice_eq(rows[j].tenant_id, tenant_id)) {
        return cfg_fail(c, "duplicate Auth config namespace at %s", epath);
      }
    }
    const femu_json_val_t *jcfg = member(entry, "config");
    if (jcfg == NULL) return cfg_fail(c, "%s.config is required", epath);
    char cfgpath[128];
    (void)snprintf(cfgpath, sizeof(cfgpath), "%s.config", epath);
    if (jcfg->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "%s must be an object", cfgpath);
    if (!check_known(c, cfgpath, jcfg, k_cfg_keys, COUNT_OF(k_cfg_keys))) return false;
    bool has_client_perms = false;
    bool dis_signup = false;
    bool dis_del = false;
    const femu_json_val_t *jclient = member(jcfg, "client");
    if (jclient != NULL) {
      char clpath[144];
      (void)snprintf(clpath, sizeof(clpath), "%s.client", cfgpath);
      if (jclient->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "%s must be an object", clpath);
      if (!check_known(c, clpath, jclient, k_client_keys, COUNT_OF(k_client_keys))) return false;
      const femu_json_val_t *jperm = member(jclient, "permissions");
      if (jperm != NULL) {
        char pmpath[160];
        (void)snprintf(pmpath, sizeof(pmpath), "%s.permissions", clpath);
        if (jperm->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "%s must be an object", pmpath);
        if (!check_known(c, pmpath, jperm, k_perm_keys, COUNT_OF(k_perm_keys))) return false;
        const femu_json_val_t *jds = member(jperm, "disabledUserSignup");
        if (jds != NULL) {
          if (jds->kind != FEMU_JSON_BOOL) return cfg_fail(c, "%s.disabledUserSignup must be a boolean", pmpath);
          dis_signup = jds->u.bool_val;
        }
        const femu_json_val_t *jdd = member(jperm, "disabledUserDeletion");
        if (jdd != NULL) {
          if (jdd->kind != FEMU_JSON_BOOL) return cfg_fail(c, "%s.disabledUserDeletion must be a boolean", pmpath);
          dis_del = jdd->u.bool_val;
        }
        has_client_perms = true;
      }
    }
    bool has_privacy = false;
    bool privacy = false;
    const femu_json_val_t *jpriv = member(jcfg, "improvedEmailPrivacy");
    if (jpriv != NULL) {
      if (jpriv->kind != FEMU_JSON_BOOL) return cfg_fail(c, "%s.improvedEmailPrivacy must be a boolean", cfgpath);
      has_privacy = true;
      privacy = jpriv->u.bool_val;
    }
    if (!femu_auth_override_config_nonempty(has_client_perms ? 1U : 0U, has_privacy ? 1U : 0U)) {
      return cfg_fail(c, "%s must specify client.permissions or improvedEmailPrivacy", cfgpath);
    }
    if (femu_auth_override_duplicates_root(
            femu_slice_eq(jp->u.str_val, default_project), tenant_id.len > 0U,
            p->auth_client_permissions_explicit, has_client_perms,
            p->auth_improved_email_privacy_explicit, has_privacy)) {
      return cfg_fail(c, "auth config override at %s duplicates explicitly configured default-project settings", epath);
    }
    if (!auth_copy(c, jp->u.str_val, &rows[i].project_id)) return cfg_fail(c, "out of memory");
    if (tenant_id.len > 0U) {
      if (!auth_copy(c, tenant_id, &rows[i].tenant_id)) return cfg_fail(c, "out of memory");
    } else {
      rows[i].tenant_id = femu_slice_from_bytes(NULL, 0U);
    }
    rows[i].has_client_permissions = has_client_perms;
    rows[i].disabled_user_signup = dis_signup;
    rows[i].disabled_user_deletion = dis_del;
    rows[i].has_improved_email_privacy = has_privacy;
    rows[i].improved_email_privacy = privacy;
  }
  p->auth_config_overrides = rows;
  p->auth_config_override_count = count;
  return true;
}

static bool read_auth_password_policy_overrides(cfg_ctx_t *c, const femu_json_val_t *v, femu_profile_t *p,
                                                femu_slice_t default_project) {
  if (v->kind != FEMU_JSON_ARRAY) return cfg_fail(c, "auth.passwordPolicyOverrides must be an array");
  size_t count = v->u.array_val.count;
  if (count == 0U) {
    p->auth_pw_overrides = NULL;
    p->auth_pw_override_count = 0U;
    return true;
  }
  femu_arena_t *arena = auth_arena(c);
  femu_auth_pw_override_t *rows =
      arena != NULL ? (femu_auth_pw_override_t *)femu_arena_alloc(arena, count * sizeof(*rows)) : NULL;
  if (rows == NULL) return cfg_fail(c, "out of memory");
  static const char *const k_entry_keys[] = {"projectId", "tenantId", "passwordPolicy"};
  for (size_t i = 0U; i < count; i++) {
    char epath[96];
    (void)snprintf(epath, sizeof(epath), "auth.passwordPolicyOverrides[%zu]", i);
    const femu_json_val_t *entry = &v->u.array_val.items[i];
    if (entry->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "%s must be an object", epath);
    if (!check_known(c, epath, entry, k_entry_keys, COUNT_OF(k_entry_keys))) return false;
    const femu_json_val_t *jp = member(entry, "projectId");
    if (jp == NULL || jp->kind != FEMU_JSON_STRING) return cfg_fail(c, "%s.projectId must be a string", epath);
    char ppath[128];
    (void)snprintf(ppath, sizeof(ppath), "%s.projectId", epath);
    if (!valid_override_ns_id(c, jp->u.str_val, ppath)) return false;
    femu_slice_t tenant_id = femu_slice_from_bytes(NULL, 0U);
    const femu_json_val_t *jt = member(entry, "tenantId");
    if (jt != NULL) {
      if (jt->kind != FEMU_JSON_STRING) return cfg_fail(c, "%s.tenantId must be a non-empty string", epath);
      char tpath[128];
      (void)snprintf(tpath, sizeof(tpath), "%s.tenantId", epath);
      if (!valid_override_ns_id(c, jt->u.str_val, tpath)) return false;
      tenant_id = jt->u.str_val;
    }
    for (size_t j = 0U; j < i; j++) {
      if (femu_slice_eq(rows[j].project_id, jp->u.str_val) && femu_slice_eq(rows[j].tenant_id, tenant_id)) {
        return cfg_fail(c, "duplicate password policy namespace at %s", epath);
      }
    }
    if (femu_auth_pw_override_ambiguous(femu_slice_eq(jp->u.str_val, default_project), tenant_id.len > 0U,
                                        p->auth_password_policy_present)) {
      return cfg_fail(c, "auth.passwordPolicy and a default-project passwordPolicyOverrides entry are ambiguous");
    }
    const femu_json_val_t *jpol = member(entry, "passwordPolicy");
    if (jpol == NULL) return cfg_fail(c, "%s.passwordPolicy is required", epath);
    char polpath[144];
    (void)snprintf(polpath, sizeof(polpath), "%s.passwordPolicy", epath);
    if (!read_auth_pw_policy_obj(c, jpol, polpath, &rows[i].policy)) return false;
    if (!auth_copy(c, jp->u.str_val, &rows[i].project_id)) return cfg_fail(c, "out of memory");
    if (tenant_id.len > 0U) {
      if (!auth_copy(c, tenant_id, &rows[i].tenant_id)) return cfg_fail(c, "out of memory");
    } else {
      rows[i].tenant_id = femu_slice_from_bytes(NULL, 0U);
    }
  }
  p->auth_pw_overrides = rows;
  p->auth_pw_override_count = count;
  return true;
}

static bool read_auth_totp(cfg_ctx_t *c, const femu_json_val_t *totp, femu_profile_t *p) {
  static const char *const k_totp_keys[] = {"periodSeconds", "digits", "windowSteps", "enrollmentSessionTtlSeconds",
                                            "revealCodes"};
  if (totp->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "auth.totp must be an object");
  if (!check_known(c, "auth.totp", totp, k_totp_keys, COUNT_OF(k_totp_keys))) return false;
  const femu_json_val_t *reveal = member(totp, "revealCodes");
  if (reveal != NULL) {
    if (reveal->kind != FEMU_JSON_BOOL) return cfg_fail(c, "auth.totp.revealCodes must be a boolean");
    p->auth_totp_reveal_codes = reveal->u.bool_val;
    p->explicit_keys |= 1U << (unsigned)FEMU_DEVDEF_AUTH_TOTP_REVEAL_CODES;
  }
  uint32_t period_seconds = 30U;
  const femu_json_val_t *period = member(totp, "periodSeconds");
  if (period != NULL) {
    uint64_t val = 0ULL;
    if (period->kind == FEMU_JSON_INT64 && period->u.int64_val > 0) val = (uint64_t)period->u.int64_val;
    else if (period->kind == FEMU_JSON_UINT64 && period->u.uint64_val > 0ULL) val = period->u.uint64_val;
    else return cfg_fail(c, "auth.totp.periodSeconds must be a positive integer");
    if (val > UINT32_MAX) return cfg_fail(c, "auth.totp.periodSeconds is too large");
    period_seconds = (uint32_t)val;
  }
  uint8_t digits = 6U;
  const femu_json_val_t *jdigits = member(totp, "digits");
  if (jdigits != NULL) {
    uint64_t val = 0ULL;
    bool ok = false;
    if (jdigits->kind == FEMU_JSON_INT64 && jdigits->u.int64_val >= 0) {
      val = (uint64_t)jdigits->u.int64_val;
      ok = femu_auth_totp_digits_ok(val);
    } else if (jdigits->kind == FEMU_JSON_UINT64) {
      val = jdigits->u.uint64_val;
      ok = femu_auth_totp_digits_ok(val);
    }
    if (!ok) return cfg_fail(c, "auth.totp.digits must be an integer from 6 through 8");
    digits = (uint8_t)val;
  }
  uint8_t window_steps = 1U;
  const femu_json_val_t *jwindow = member(totp, "windowSteps");
  if (jwindow != NULL) {
    uint64_t val = 0ULL;
    bool ok = false;
    if (jwindow->kind == FEMU_JSON_INT64 && jwindow->u.int64_val >= 0) {
      val = (uint64_t)jwindow->u.int64_val;
      ok = femu_auth_totp_window_ok(val);
    } else if (jwindow->kind == FEMU_JSON_UINT64) {
      val = jwindow->u.uint64_val;
      ok = femu_auth_totp_window_ok(val);
    }
    if (!ok) return cfg_fail(c, "auth.totp.windowSteps must be an integer from 0 through 10");
    window_steps = (uint8_t)val;
  }
  int64_t ttl_seconds = 900LL;
  const femu_json_val_t *jttl = member(totp, "enrollmentSessionTtlSeconds");
  if (jttl != NULL) {
    if (jttl->kind == FEMU_JSON_INT64 && jttl->u.int64_val > 0) {
      ttl_seconds = jttl->u.int64_val;
    } else if (jttl->kind == FEMU_JSON_UINT64 && jttl->u.uint64_val > 0ULL) {
      if (jttl->u.uint64_val > (uint64_t)INT64_MAX) {
        return cfg_fail(c, "auth.totp.enrollmentSessionTtlSeconds is too large");
      }
      ttl_seconds = (int64_t)jttl->u.uint64_val;
    } else {
      return cfg_fail(c, "auth.totp.enrollmentSessionTtlSeconds must be a positive integer");
    }
  }
  if (!(totp->u.object_val.count == 1U && reveal != NULL)) {
    p->auth_totp_configured = true;
    p->auth_totp_period_seconds = period_seconds;
    p->auth_totp_digits = digits;
    p->auth_totp_window_steps = window_steps;
    p->auth_totp_enrollment_session_ttl_seconds = ttl_seconds;
  }
  return true;
}

/* Parses a positive protobuf duration string (`parse_protobuf_duration`, config.rs 813-860). */
static bool read_protobuf_duration(cfg_ctx_t *c, const femu_json_val_t *v, const char *path,
                                   femu_i128_t *out_duration) {
  if (v->kind != FEMU_JSON_STRING) return cfg_fail(c, "%s must be a protobuf duration string", path);
  femu_slice_t s = v->u.str_val;
  if (s.len < 2U || s.ptr[s.len - 1U] != 's' || s.ptr[0] == '+' || s.ptr[0] == '-') {
    return cfg_fail(c, "%s must be a positive protobuf duration", path);
  }
  size_t body_len = s.len - 1U;
  size_t dot = body_len;
  for (size_t i = 0U; i < body_len; i++) {
    if (s.ptr[i] == '.') {
      dot = i;
      break;
    }
  }
  size_t sec_len = dot;
  size_t frac_len = dot < body_len ? (body_len - dot - 1U) : 0U;
  if ((dot < body_len && frac_len == 0U) || sec_len == 0U || frac_len > 9U) {
    return cfg_fail(c, "%s must use a decimal protobuf duration such as 86400s", path);
  }
  for (size_t i = 0U; i < sec_len; i++) {
    if (s.ptr[i] < '0' || s.ptr[i] > '9') {
      return cfg_fail(c, "%s must use a decimal protobuf duration such as 86400s", path);
    }
  }
  for (size_t i = 0U; i < frac_len; i++) {
    uint8_t ch = s.ptr[dot + 1U + i];
    if (ch < '0' || ch > '9') {
      return cfg_fail(c, "%s must use a decimal protobuf duration such as 86400s", path);
    }
  }
  __int128 secs = 0;
  const __int128 max_i128 = ((__int128)1 << 126) - 1 + ((__int128)1 << 126);
  for (size_t i = 0U; i < sec_len; i++) {
    int d = (int)(s.ptr[i] - '0');
    if (secs > (max_i128 - d) / 10) {
      return cfg_fail(c, "%s seconds are outside the supported range", path);
    }
    secs = secs * 10 + d;
  }
  uint32_t frac = 0U;
  for (size_t i = 0U; i < 9U; i++) {
    uint32_t d = i < frac_len ? (uint32_t)(s.ptr[dot + 1U + i] - '0') : 0U;
    frac = frac * 10U + d;
  }
  unsigned __int128 usecs = (unsigned __int128)secs;
  uint64_t secs_hi = (uint64_t)(usecs >> 64);
  uint64_t secs_lo = (uint64_t)usecs;
  if (!femu_auth_quota_duration_fits_i128(secs_hi, secs_lo, frac)) {
    return cfg_fail(c, "%s is outside the supported range", path);
  }
  if (secs == 0 && frac == 0U) return cfg_fail(c, "%s must be positive", path);
  unsigned __int128 total_ns = (unsigned __int128)secs * 1000000000U + (unsigned __int128)frac;
  *out_duration = (femu_i128_t){.hi = (int64_t)(total_ns >> 64), .lo = (uint64_t)total_ns};
  return true;
}

static bool read_auth_quota(cfg_ctx_t *c, const femu_json_val_t *v, femu_profile_t *p) {
  if (v->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "auth.quota must be an object");
  static const char *const k_keys[] = {"signUpQuotaConfig"};
  if (!check_known(c, "auth.quota", v, k_keys, COUNT_OF(k_keys))) return false;
  p->auth_signup_quota_explicit = true;
  p->auth_signup_quota_present = false;
  const femu_json_val_t *q = member(v, "signUpQuotaConfig");
  if (q == NULL || q->kind == FEMU_JSON_NULL) return true;
  if (q->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "auth.quota.signUpQuotaConfig must be an object or null");
  static const char *const k_sub[] = {"quota", "startTime", "quotaDuration"};
  if (!check_known(c, "auth.quota.signUpQuotaConfig", q, k_sub, COUNT_OF(k_sub))) return false;
  const femu_json_val_t *jq = member(q, "quota");
  bool q_ok = jq != NULL && jq->kind == FEMU_JSON_STRING && jq->u.str_val.len > 0U;
  uint64_t q_num = 0ULL;
  for (size_t i = 0U; q_ok && i < jq->u.str_val.len; i++) {
    uint8_t ch = jq->u.str_val.ptr[i];
    if (ch < '0' || ch > '9') {
      q_ok = false;
      break;
    }
    uint64_t d = (uint64_t)(ch - '0');
    if (!femu_auth_quota_int64_digit_ok(q_num, d)) {
      q_ok = false;
      break;
    }
    q_num = q_num * 10ULL + d;
  }
  if (!q_ok) return cfg_fail(c, "auth.quota.signUpQuotaConfig.quota must be a non-negative decimal int64 string");
  const femu_json_val_t *jstart = member(q, "startTime");
  if (jstart == NULL || jstart->kind != FEMU_JSON_STRING) {
    return cfg_fail(c, "auth.quota.signUpQuotaConfig.startTime must be an RFC3339 string");
  }
  femu_i128_t start_ns;
  size_t at = 0U;
  if (femu_parse_rfc3339(jstart->u.str_val, &start_ns, &at) != FEMU_CLOCK_OK) {
    return cfg_fail(c, "auth.quota.signUpQuotaConfig.startTime: invalid RFC 3339 timestamp at byte %zu: expected %s",
                    at, femu_rfc3339_expected(jstart->u.str_val, at));
  }
  const femu_json_val_t *jdur = member(q, "quotaDuration");
  if (jdur == NULL) return cfg_fail(c, "auth.quota.signUpQuotaConfig.quotaDuration is required");
  femu_i128_t duration_ns = femu_i128_zero();
  if (!read_protobuf_duration(c, jdur, "auth.quota.signUpQuotaConfig.quotaDuration", &duration_ns)) {
    return false;
  }
  femu_arena_t *owned = auth_arena(c);
  if (owned == NULL) return cfg_fail(c, "out of memory");
  uint8_t *qcopy = (uint8_t *)femu_arena_alloc(owned, jq->u.str_val.len + 1U);
  if (qcopy == NULL) return cfg_fail(c, "out of memory");
  memcpy(qcopy, jq->u.str_val.ptr, jq->u.str_val.len);
  qcopy[jq->u.str_val.len] = '\0';
  p->auth_signup_quota_present = true;
  p->auth_signup_quota_value = femu_slice_from_bytes(qcopy, jq->u.str_val.len);
  p->auth_signup_quota_num = q_num;
  p->auth_signup_quota_start = start_ns;
  p->auth_signup_quota_duration = duration_ns;
  return true;
}

static bool read_auth_quota_simulation(cfg_ctx_t *c, const femu_json_val_t *v, femu_profile_t *p) {
  if (v->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "auth.quotaSimulation must be an object");
  static const char *const k_keys[] = {"mode", "algorithm", "defaultQuotaPerHour", "maxTrackedBuckets"};
  if (!check_known(c, "auth.quotaSimulation", v, k_keys, COUNT_OF(k_keys))) return false;
  uint8_t mode = 0U;
  const femu_json_val_t *jmode = member(v, "mode");
  if (jmode != NULL) {
    if (jmode->kind != FEMU_JSON_STRING) return cfg_fail(c, "auth.quotaSimulation.mode must be a string");
    if (femu_slice_eq(jmode->u.str_val, femu_slice_from_cstr("off"))) mode = 0U;
    else if (femu_slice_eq(jmode->u.str_val, femu_slice_from_cstr("observe"))) mode = 1U;
    else if (femu_slice_eq(jmode->u.str_val, femu_slice_from_cstr("enforce"))) mode = 2U;
    else return cfg_fail(c, "auth.quotaSimulation.mode must be off, observe, or enforce");
  }
  const femu_json_val_t *jalg = member(v, "algorithm");
  if (jalg != NULL) {
    if (jalg->kind != FEMU_JSON_STRING) return cfg_fail(c, "auth.quotaSimulation.algorithm must be a string");
    if (!femu_slice_eq(jalg->u.str_val, femu_slice_from_cstr("fixed-window-v1"))) {
      return cfg_fail(c, "auth.quotaSimulation.algorithm must be \"fixed-window-v1\"");
    }
  }
  uint64_t per_hour = 100ULL;
  const femu_json_val_t *jph = member(v, "defaultQuotaPerHour");
  if (jph != NULL) {
    uint64_t val = 0ULL;
    bool ok = false;
    if (jph->kind == FEMU_JSON_INT64 && jph->u.int64_val >= 0) {
      val = (uint64_t)jph->u.int64_val;
      ok = femu_auth_quota_per_hour_ok(val);
    } else if (jph->kind == FEMU_JSON_UINT64) {
      val = jph->u.uint64_val;
      ok = femu_auth_quota_per_hour_ok(val);
    }
    if (!ok) return cfg_fail(c, "auth.quotaSimulation.defaultQuotaPerHour must be an integer from 0 through 1000000");
    per_hour = val;
  }
  uint64_t buckets = 4096ULL;
  const femu_json_val_t *jbuckets = member(v, "maxTrackedBuckets");
  if (jbuckets != NULL) {
    uint64_t val = 0ULL;
    bool ok = false;
    if (jbuckets->kind == FEMU_JSON_INT64 && jbuckets->u.int64_val >= 0) {
      val = (uint64_t)jbuckets->u.int64_val;
      ok = femu_auth_quota_buckets_ok(val);
    } else if (jbuckets->kind == FEMU_JSON_UINT64) {
      val = jbuckets->u.uint64_val;
      ok = femu_auth_quota_buckets_ok(val);
    }
    if (!ok) return cfg_fail(c, "auth.quotaSimulation.maxTrackedBuckets must be an integer from 1 through 65536");
    buckets = val;
  }
  p->auth_quota_sim_explicit = true;
  p->auth_quota_sim_mode = mode;
  p->auth_quota_sim_default_per_hour = per_hour;
  p->auth_quota_sim_max_buckets = buckets;
  return true;
}

static bool dup_arena_slice(femu_arena_t *arena, femu_slice_t src, femu_slice_t *dst) {
  if (src.len == 0U) {
    *dst = femu_slice_from_bytes(NULL, 0U);
    return true;
  }
  uint8_t *copy = (uint8_t *)femu_arena_alloc(arena, src.len);
  if (copy == NULL) return false;
  memcpy(copy, src.ptr, src.len);
  *dst = femu_slice_from_bytes(copy, src.len);
  return true;
}

static bool read_auth_blocking_trigger(cfg_ctx_t *c, const femu_json_val_t *v, const char *path,
                                       bool *out_present, femu_slice_t *out_fn, femu_slice_t *out_region) {
  static const char *const k_trigger_keys[] = {"function", "region"};
  *out_present = false;
  *out_fn = femu_slice_from_bytes(NULL, 0U);
  *out_region = femu_slice_from_bytes(NULL, 0U);
  if (v->kind == FEMU_JSON_NULL) return true;
  if (v->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "%s must be an object or null", path);
  if (!check_known(c, path, v, k_trigger_keys, COUNT_OF(k_trigger_keys))) return false;
  const femu_json_val_t *fn = member(v, "function");
  if (fn == NULL || fn->kind != FEMU_JSON_STRING || fn->u.str_val.len == 0U) {
    return cfg_fail(c, "%s.function must be a non-empty string", path);
  }
  const femu_json_val_t *reg = member(v, "region");
  if (reg != NULL && (reg->kind != FEMU_JSON_STRING || reg->u.str_val.len == 0U)) {
    return cfg_fail(c, "%s.region must be a non-empty string", path);
  }
  femu_arena_t *owned = auth_arena(c);
  if (owned == NULL || !dup_arena_slice(owned, fn->u.str_val, out_fn) ||
      (reg != NULL && !dup_arena_slice(owned, reg->u.str_val, out_region))) {
    return cfg_fail(c, "%s: out of memory", path);
  }
  *out_present = true;
  return true;
}

static bool read_auth_blocking_functions(cfg_ctx_t *c, const femu_json_val_t *blocking, femu_profile_t *p) {
  static const char *const k_blocking_keys[] = {"triggers", "forwardInboundCredentials"};
  static const char *const k_trigger_event_keys[] = {"beforeCreate", "beforeSignIn"};
  static const char *const k_forward_keys[] = {"idToken", "accessToken", "refreshToken"};
  if (blocking->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "auth.blockingFunctions must be an object");
  if (!check_known(c, "auth.blockingFunctions", blocking, k_blocking_keys, COUNT_OF(k_blocking_keys))) return false;

  bool triggers_present = false;
  bool bc_present = false, bsi_present = false;
  femu_slice_t bc_fn = femu_slice_from_bytes(NULL, 0U), bc_reg = femu_slice_from_bytes(NULL, 0U);
  femu_slice_t bsi_fn = femu_slice_from_bytes(NULL, 0U), bsi_reg = femu_slice_from_bytes(NULL, 0U);
  const femu_json_val_t *triggers = member(blocking, "triggers");
  if (triggers != NULL) {
    if (triggers->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "auth.blockingFunctions.triggers must be an object");
    if (!check_known(c, "auth.blockingFunctions.triggers", triggers, k_trigger_event_keys,
                     COUNT_OF(k_trigger_event_keys))) {
      return false;
    }
    const femu_json_val_t *bc = member(triggers, "beforeCreate");
    if (bc != NULL && !read_auth_blocking_trigger(c, bc, "auth.blockingFunctions.triggers.beforeCreate", &bc_present,
                                                  &bc_fn, &bc_reg)) {
      return false;
    }
    const femu_json_val_t *bsi = member(triggers, "beforeSignIn");
    if (bsi != NULL && !read_auth_blocking_trigger(c, bsi, "auth.blockingFunctions.triggers.beforeSignIn", &bsi_present,
                                                   &bsi_fn, &bsi_reg)) {
      return false;
    }
    triggers_present = true;
  }

  bool forward_present = false;
  bool id_token = false, access_token = false, refresh_token = false;
  const femu_json_val_t *fwd = member(blocking, "forwardInboundCredentials");
  if (fwd != NULL) {
    if (fwd->kind != FEMU_JSON_OBJECT) {
      return cfg_fail(c, "auth.blockingFunctions.forwardInboundCredentials must be an object");
    }
    if (!check_known(c, "auth.blockingFunctions.forwardInboundCredentials", fwd, k_forward_keys,
                     COUNT_OF(k_forward_keys))) {
      return false;
    }
    const femu_json_val_t *jid = member(fwd, "idToken");
    if (jid != NULL) {
      if (jid->kind != FEMU_JSON_BOOL) {
        return cfg_fail(c, "auth.blockingFunctions.forwardInboundCredentials.idToken must be a boolean");
      }
      id_token = jid->u.bool_val;
    }
    const femu_json_val_t *jacc = member(fwd, "accessToken");
    if (jacc != NULL) {
      if (jacc->kind != FEMU_JSON_BOOL) {
        return cfg_fail(c, "auth.blockingFunctions.forwardInboundCredentials.accessToken must be a boolean");
      }
      access_token = jacc->u.bool_val;
    }
    const femu_json_val_t *jref = member(fwd, "refreshToken");
    if (jref != NULL) {
      if (jref->kind != FEMU_JSON_BOOL) {
        return cfg_fail(c, "auth.blockingFunctions.forwardInboundCredentials.refreshToken must be a boolean");
      }
      refresh_token = jref->u.bool_val;
    }
    if (!femu_auth_blocking_forward_ok(p->auth_forward_inbound_credentials ? 1U : 0U, id_token ? 1U : 0U,
                                       access_token ? 1U : 0U, refresh_token ? 1U : 0U)) {
      return cfg_fail(c,
                      "auth.blockingFunctions.forwardInboundCredentials cannot enable a token while "
                      "auth.forwardInboundCredentials is false");
    }
    forward_present = true;
  }

  p->auth_blocking_functions_configured = true;
  p->auth_blocking_triggers_present = triggers_present;
  p->auth_blocking_before_create_present = bc_present;
  p->auth_blocking_before_create_function = bc_fn;
  p->auth_blocking_before_create_region = bc_reg;
  p->auth_blocking_before_sign_in_present = bsi_present;
  p->auth_blocking_before_sign_in_function = bsi_fn;
  p->auth_blocking_before_sign_in_region = bsi_reg;
  p->auth_blocking_forward_present = forward_present;
  p->auth_blocking_forward_id_token = id_token;
  p->auth_blocking_forward_access_token = access_token;
  p->auth_blocking_forward_refresh_token = refresh_token;
  return true;
}

static bool read_auth(cfg_ctx_t *c, const femu_json_val_t *root, femu_arena_t *scratch) {
  femu_profile_t *p = &c->cfg->profile;
  const femu_json_val_t *a = member(root, "auth");
  if (a == NULL) return true;
  if (a->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "auth must be an object");
  if (!check_known(c, "auth", a, k_auth_keys, COUNT_OF(k_auth_keys))) return false;
  const femu_json_val_t *signing = member(a, "idTokenSigning");
  if (signing != NULL) {
    if (signing->kind != FEMU_JSON_STRING) return cfg_fail(c, "auth.idTokenSigning must be a string");
    if (femu_slice_eq(signing->u.str_val, femu_slice_from_cstr("session-rsa"))) {
      p->id_token_signing_session_rsa = true;
    } else if (femu_slice_eq(signing->u.str_val, femu_slice_from_cstr("unsigned-emulator"))) {
      p->id_token_signing_session_rsa = false;
    } else {
      char quoted[160];
      debug_quote(signing->u.str_val, quoted, sizeof(quoted));
      return cfg_fail(c, "unknown auth.idTokenSigning %s", quoted);
    }
  }
  const femu_json_val_t *req_key = member(a, "requireClientApiKey");
  if (req_key != NULL) {
    if (req_key->kind != FEMU_JSON_BOOL) return cfg_fail(c, "auth.requireClientApiKey must be a boolean");
    p->auth_require_client_api_key = req_key->u.bool_val;
  }
  const femu_json_val_t *keys = member(a, "apiKeys");
  if (keys != NULL && !read_auth_api_keys(c, keys)) return false;
  const femu_json_val_t *tenant_fmt = member(a, "tenantIdFormat");
  if (tenant_fmt != NULL) {
    if (tenant_fmt->kind == FEMU_JSON_STRING &&
        femu_slice_eq(tenant_fmt->u.str_val, femu_slice_from_cstr("readable"))) {
      p->auth_tenant_id_format_generated = false;
    } else if (tenant_fmt->kind == FEMU_JSON_STRING &&
               femu_slice_eq(tenant_fmt->u.str_val, femu_slice_from_cstr("generated"))) {
      p->auth_tenant_id_format_generated = true;
    } else {
      return cfg_fail(c, "auth.tenantIdFormat must be \"readable\" or \"generated\"");
    }
    p->explicit_keys |= 1U << (unsigned)FEMU_DEVDEF_AUTH_TENANT_ID_FORMAT;
  }
  const femu_json_val_t *allow_custom = member(a, "allowUnsignedCustomTokens");
  if (allow_custom != NULL) {
    if (allow_custom->kind != FEMU_JSON_BOOL) return cfg_fail(c, "auth.allowUnsignedCustomTokens must be a boolean");
    p->auth_allow_unsigned_custom_tokens = allow_custom->u.bool_val;
    p->explicit_keys |= 1U << (unsigned)FEMU_DEVDEF_AUTH_ALLOW_UNSIGNED_CUSTOM_TOKENS;
  }
  const femu_json_val_t *allow_id = member(a, "allowUnsignedIdTokens");
  if (allow_id != NULL) {
    if (allow_id->kind != FEMU_JSON_BOOL) return cfg_fail(c, "auth.allowUnsignedIdTokens must be a boolean");
    p->auth_allow_unsigned_id_tokens = allow_id->u.bool_val;
    p->explicit_keys |= 1U << (unsigned)FEMU_DEVDEF_AUTH_ALLOW_UNSIGNED_ID_TOKENS;
  }
  const femu_json_val_t *signers = member(a, "customTokenSigners");
  if (signers != NULL && !read_custom_token_signers(c, signers, scratch)) return false;
  const femu_json_val_t *idp_signers = member(a, "idpSigners");
  if (idp_signers != NULL && !read_idp_signers(c, idp_signers, scratch)) return false;
  if (!read_idp_assertions(c, a, idp_signers != NULL)) return false;
  const femu_json_val_t *providers = member(a, "providers");
  if (providers != NULL) {
    femu_arena_t *owned = auth_arena(c);
    if (owned == NULL) return cfg_fail(c, "auth.providers: out of memory");
    char prov_err[512];
    prov_err[0] = '\0';
    if (!femu_auth_parse_provider_seeds(providers, p->kind == FEMU_PROFILE_STRICT, owned, scratch, p, prov_err,
                                        sizeof(prov_err))) {
      return cfg_fail(c, "%s", prov_err[0] != '\0' ? prov_err : "auth.providers: invalid");
    }
  }
  const femu_json_val_t *fwd_in = member(a, "forwardInboundCredentials");
  if (fwd_in != NULL) {
    if (fwd_in->kind != FEMU_JSON_BOOL) return cfg_fail(c, "auth.forwardInboundCredentials must be a boolean");
    p->auth_forward_inbound_credentials = fwd_in->u.bool_val;
  }
  const femu_json_val_t *privacy = member(a, "improvedEmailPrivacy");
  if (privacy != NULL) {
    if (privacy->kind != FEMU_JSON_BOOL) return cfg_fail(c, "auth.improvedEmailPrivacy must be a boolean");
    p->auth_improved_email_privacy = privacy->u.bool_val;
    p->auth_improved_email_privacy_explicit = true;
  }
  const femu_json_val_t *log_codes = member(a, "logActionCodes");
  if (log_codes != NULL) {
    if (log_codes->kind != FEMU_JSON_BOOL) return cfg_fail(c, "auth.logActionCodes must be a boolean");
    p->auth_log_action_codes = log_codes->u.bool_val;
  }
  if (!read_auth_project_switches(c, a, p)) return false;
  femu_slice_t default_project =
      c->cfg->auth_project.len > 0U ? c->cfg->auth_project : femu_slice_from_cstr("demo-app");
  const femu_json_val_t *cfg_overrides = member(a, "configOverrides");
  if (cfg_overrides != NULL && !read_auth_config_overrides(c, cfg_overrides, p, default_project)) return false;
  const femu_json_val_t *blocking = member(a, "blockingFunctions");
  if (blocking != NULL && !read_auth_blocking_functions(c, blocking, p)) return false;
  const femu_json_val_t *policy = member(a, "passwordPolicy");
  if (policy != NULL && !read_auth_password_policy(c, policy, p)) return false;
  const femu_json_val_t *pw_overrides = member(a, "passwordPolicyOverrides");
  if (pw_overrides != NULL && !read_auth_password_policy_overrides(c, pw_overrides, p, default_project)) return false;
  const femu_json_val_t *totp = member(a, "totp");
  if (totp != NULL && !read_auth_totp(c, totp, p)) return false;
  const femu_json_val_t *quota = member(a, "quota");
  if (quota != NULL && !read_auth_quota(c, quota, p)) return false;
  const femu_json_val_t *quota_sim = member(a, "quotaSimulation");
  if (quota_sim != NULL && !read_auth_quota_simulation(c, quota_sim, p)) return false;
  const femu_json_val_t *mfa = member(a, "mfa");
  char mfa_err[512];
  if (mfa != NULL && mfa->kind != FEMU_JSON_NULL && !femu_auth_parse_mfa_seed(mfa, p, mfa_err, sizeof(mfa_err))) {
    return cfg_fail(c, "auth.mfa: %s", mfa_err);
  }
  const femu_json_val_t *domains = member(a, "authorizedDomains");
  if (domains != NULL && domains->kind != FEMU_JSON_NULL) {
    femu_arena_t *owned = auth_arena(c);
    if (owned == NULL) return cfg_fail(c, "auth.authorizedDomains: out of memory");
    femu_slice_t dom_err = femu_slice_from_bytes(NULL, 0U);
    if (!femu_auth_parse_authorized_domains_seed(domains, p->kind == FEMU_PROFILE_STRICT, owned, scratch,
                                                 &p->auth_authorized_domains, &p->auth_authorized_domain_count,
                                                 &dom_err)) {
      return cfg_fail_text(c, "auth.authorizedDomains: ",
                           dom_err.len > 0U ? dom_err : femu_slice_from_cstr("out of memory"), "");
    }
    p->auth_authorized_domains_present = true;
  }
  const femu_json_val_t *mt = member(a, "multiTenant");
  if (mt != NULL && mt->kind != FEMU_JSON_NULL) {
    if (mt->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "auth.multiTenant must be an object");
    for (size_t i = 0U; i < mt->u.object_val.count; i++) {
      femu_slice_t k = mt->u.object_val.members[i].key;
      const femu_json_val_t *v = mt->u.object_val.members[i].value;
      if (!femu_slice_eq(k, femu_slice_from_cstr("allowTenants"))) {
        char *quoted = femu_services_debug_string(k);
        if (quoted == NULL) return cfg_fail(c, "out of memory");
        bool r = cfg_fail_text(c, "auth.multiTenant: unknown key ", femu_slice_from_cstr(quoted), "");
        free(quoted);
        return r;
      }
      if (v->kind != FEMU_JSON_BOOL) return cfg_fail(c, "auth.multiTenant.allowTenants must be a boolean");
      p->auth_allow_tenants_configured = v->u.bool_val ? FEMU_TRISTATE_TRUE : FEMU_TRISTATE_FALSE;
      p->explicit_keys |= 1U << (unsigned)FEMU_DEVDEF_AUTH_MULTI_TENANT_ALLOW_TENANTS;
    }
  }
  const femu_json_val_t *tenants = member(a, "tenants");
  if (tenants != NULL && tenants->kind != FEMU_JSON_NULL) {
    femu_arena_t *owned = auth_arena(c);
    if (owned == NULL) return cfg_fail(c, "auth.tenants: out of memory");
    char tn_err[512];
    tn_err[0] = '\0';
    if (!femu_auth_parse_tenant_seeds(tenants, p, owned, scratch, &p->auth_tenant_seeds,
                                      &p->auth_tenant_seed_count, tn_err, sizeof(tn_err))) {
      return cfg_fail(c, "%s", tn_err[0] != '\0' ? tn_err : "auth.tenants: invalid");
    }
  }
  static const char *const k_read[] = {"improvedEmailPrivacy", "idTokenSigning", "requireClientApiKey", "apiKeys",
                                       "tenantIdFormat", "allowUnsignedCustomTokens", "allowUnsignedIdTokens",
                                       "customTokenSigners", "idpSigners", "idpAssertions", "providers", "signIn",
                                       "client", "configOverrides", "passwordPolicy", "passwordPolicyOverrides",
                                       "totp", "quota", "quotaSimulation", "mfa", "authorizedDomains", "multiTenant",
                                       "tenants", "forwardInboundCredentials", "blockingFunctions", "logActionCodes"};
  note_unimplemented(c, "auth", a, k_read, COUNT_OF(k_read));
  return true;
}

static bool read_appcheck_tokens(cfg_ctx_t *c, const femu_json_val_t *ac) {
  const femu_json_val_t *signing = member(ac, "tokenSigning");
  if (signing != NULL) {
    if (signing->kind != FEMU_JSON_STRING) return cfg_fail(c, "appCheck.tokenSigning must be a string");
    if (!femu_slice_eq(signing->u.str_val, femu_slice_from_cstr("instance-rsa"))) {
      char *quoted = femu_services_debug_string(signing->u.str_val);
      if (quoted == NULL) return cfg_fail(c, "out of memory");
      cfg_fail_text(c, "appCheck.tokenSigning ", femu_slice_from_cstr(quoted), " is not supported; only \"instance-rsa\" is");
      free(quoted);
      return false;
    }
  }
  const femu_json_val_t *ttl = member(ac, "tokenTtlSeconds");
  if (ttl == NULL) return true;
  if (ttl->kind != FEMU_JSON_INT64) return cfg_fail(c, "appCheck.tokenTtlSeconds must be an integer");
  if (!femu_appcheck_ttl_valid(ttl->u.int64_val)) {
    return cfg_fail(c, "appCheck.tokenTtlSeconds must be between 1800 and 604800 seconds inclusive");
  }
  return true;
}

static bool read_appcheck_digests(cfg_ctx_t *c, const femu_json_val_t *digests, const char *section) {
  if (digests == NULL) return true;
  if (digests->kind != FEMU_JSON_ARRAY) return cfg_fail(c, "%s.debugTokenSha256 must be an array", section);
  for (size_t i = 0U; i < digests->u.array_val.count; ++i) {
    const femu_json_val_t *item = &digests->u.array_val.items[i];
    if (item->kind != FEMU_JSON_STRING) return cfg_fail(c, "%s.debugTokenSha256 entries must be strings", section);
    femu_slice_t text = item->u.str_val;
    bool valid = text.len == 64U;
    for (size_t j = 0U; valid && j < text.len; ++j) valid = femu_appcheck_hex_value(text.ptr[j]) != 16U;
    if (!valid) {
      return cfg_fail(c, "%s.debugTokenSha256: debugTokenSha256 must be 64 lowercase hexadecimal characters", section);
    }
  }
  return true;
}

/* Validate every row's shape before checking services and registration bindings. */
static bool read_appcheck_apps(cfg_ctx_t *c, const femu_json_val_t *apps) {
  if (apps == NULL) return true;
  if (apps->kind != FEMU_JSON_ARRAY) return cfg_fail(c, "appCheck.apps must be an array");
  if (apps->u.array_val.count > FEMU_APPCHECK_MAX_APPS) {
    return cfg_fail(c, "appCheck.apps: at most %u apps may be configured", FEMU_APPCHECK_MAX_APPS);
  }
  static const char *const keys[] = {"enabled", "projectId", "projectNumber", "appId", "debugTokenSha256"};
  for (size_t i = 0U; i < apps->u.array_val.count; ++i) {
    const femu_json_val_t *row = &apps->u.array_val.items[i];
    char section[40];
    snprintf(section, sizeof(section), "appCheck.apps[%zu]", i);
    if (row->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "%s must be an object", section);
    if (!check_known(c, section, row, keys, COUNT_OF(keys))) return false;
    uint32_t problem = femu_appcheck_row_problem(member(row, "enabled"), member(row, "projectId"),
                                                 member(row, "projectNumber"), member(row, "appId"));
    if (problem == 1U) return cfg_fail(c, "%s.enabled must be a boolean", section);
    if (!read_appcheck_digests(c, member(row, "debugTokenSha256"), section)) return false;
    if (problem != 0U) return cfg_fail(c, "%s.%s is required and must be a string", section, keys[problem - 1U]);
  }
  return true;
}

static bool appcheck_storage_requests_valid(const femu_json_val_t *value) {
  return value == NULL || two_way(value, "loopback", "capability") != 2U;
}

/* JSON object keys are sorted. The first non-off service is therefore auth, firestore or storage in that order. */
static bool read_appcheck_services(cfg_ctx_t *c, const femu_json_val_t *services, bool enabled) {
  if (services == NULL) return true;
  if (services->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "appCheck.services must be an object");
  static const char *const keys[] = {"auth", "firestore", "storage"};
  const femu_json_member_t *disabled = NULL;
  for (size_t i = 0U; i < services->u.object_val.count; ++i) {
    const femu_json_member_t *entry = &services->u.object_val.members[i];
    femu_slice_t key = entry->key;
    bool known = key_in(key, keys, COUNT_OF(keys));
    femu_appcheck_mode_t mode = FEMU_APPCHECK_MODE_OFF;
    bool valid = femu_appcheck_parse_mode(entry->value, &mode);
    uint32_t problem = femu_appcheck_service_problem(known, valid, enabled, mode == FEMU_APPCHECK_MODE_OFF, disabled != NULL);
    if (problem == 1U) return cfg_fail_text(c, "unknown config key appCheck.services.", key, "");
    if (problem == 2U) {
      return cfg_fail(c, "appCheck.services.%.*s must be one of off, unenforced, enforced", (int)key.len, (const char *)key.ptr);
    }
    if (problem == 3U) disabled = entry;
  }
  if (disabled == NULL) return true;
  femu_slice_t value = disabled->value->u.str_val;
  return cfg_fail(c, "appCheck.services.%.*s is %.*s while appCheck.enabled is false",
                  (int)disabled->key.len, (const char *)disabled->key.ptr, (int)value.len, (const char *)value.ptr);
}

typedef struct {
  femu_slice_t project;
  femu_slice_t number;
  femu_slice_t app;
} appcheck_binding_t;

/* The loader borrows the parsed identifiers. It never installs a registry or generates an epoch. */
static const char *appcheck_binding_error(const appcheck_binding_t *bindings, size_t index, size_t digests) {
  const appcheck_binding_t *entry = &bindings[index];
  if (!femu_appcheck_metadata_size(entry->project.len, true)) return "projectId must be a non-empty name of at most 63 bytes";
  if (!femu_appcheck_project_number_ok(entry->number)) return "projectNumber must be decimal ASCII digits without a leading zero";
  if (!femu_appcheck_metadata_size(entry->app.len, false)) return "appId must be non-empty and at most 256 UTF-8 bytes";
  femu_slice_t embedded;
  if (femu_appcheck_embedded_project_number(entry->app, &embedded) && !femu_slice_eq(embedded, entry->number)) {
    return "the project number embedded in the app ID does not match projectNumber";
  }
  if (digests > FEMU_APPCHECK_MAX_DEBUG_TOKENS_PER_APP) {
    return "at most 128 debug-token digests may be registered per app";
  }
  bool duplicate = false, number_conflict = false, project_conflict = false, reused = false;
  for (size_t i = 0U; i < index; ++i) {
    bool project = femu_slice_eq(bindings[i].project, entry->project);
    bool number = femu_slice_eq(bindings[i].number, entry->number);
    bool app = femu_slice_eq(bindings[i].app, entry->app);
    duplicate |= project && app;
    number_conflict |= project && !number;
    project_conflict |= number && !project;
    reused |= app && !project;
  }
  static const char *const reasons[] = {
      NULL, "duplicate (projectId, appId) registration", "one project ID maps to exactly one project number",
      "one project number maps to exactly one project ID", "one app ID belongs to exactly one project"};
  return reasons[femu_appcheck_binding_problem(duplicate, number_conflict, project_conflict, reused)];
}

static bool read_appcheck_bindings(cfg_ctx_t *c, const femu_json_val_t *apps, femu_arena_t *arena) {
  if (apps == NULL || apps->u.array_val.count == 0U) return true;
  /* read_appcheck_apps has bounded the list and checked the types of every field. */
  appcheck_binding_t *bindings = femu_arena_alloc(arena, apps->u.array_val.count * sizeof(*bindings));
  if (bindings == NULL) return cfg_fail(c, "out of memory");
  for (size_t i = 0U; i < apps->u.array_val.count; ++i) {
    const femu_json_val_t *row = &apps->u.array_val.items[i];
    bindings[i].project = member(row, "projectId")->u.str_val;
    bindings[i].number = member(row, "projectNumber")->u.str_val;
    bindings[i].app = member(row, "appId")->u.str_val;
    const femu_json_val_t *digests = member(row, "debugTokenSha256");
    const char *reason = appcheck_binding_error(bindings, i, digests == NULL ? 0U : digests->u.array_val.count);
    if (reason != NULL) {
      char suffix[128];
      (void)snprintf(suffix, sizeof(suffix), "): %s", reason);
      return cfg_fail_text(c, "appCheck.apps (", bindings[i].app, suffix);
    }
  }
  return true;
}

static bool read_appcheck(cfg_ctx_t *c, const femu_json_val_t *root, femu_arena_t *arena) {
  femu_profile_t *p = &c->cfg->profile;
  const femu_json_val_t *ac = member(root, "appCheck");
  if (ac == NULL) return true;
  if (ac->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "appCheck must be an object");
  if (!check_known(c, "appCheck", ac, k_appcheck_keys, COUNT_OF(k_appcheck_keys))) return false;
  const femu_json_val_t *enabled = member(ac, "enabled");
  if (enabled != NULL && enabled->kind != FEMU_JSON_BOOL) return cfg_fail(c, "appCheck.enabled must be a boolean");
  /* A block asks for production's rule (registered tokens) unless it says otherwise. */
  femu_appcheck_debug_tokens_t tokens = FEMU_APPCHECK_DEBUG_TOKENS_REGISTERED;
  const femu_json_val_t *dt = member(ac, "debugTokens");
  if (dt != NULL) {
    if (dt->kind == FEMU_JSON_STRING && femu_slice_eq(dt->u.str_val, femu_slice_from_cstr("any"))) {
      tokens = FEMU_APPCHECK_DEBUG_TOKENS_ANY;
    } else if (!(dt->kind == FEMU_JSON_STRING && femu_slice_eq(dt->u.str_val, femu_slice_from_cstr("registered")))) {
      return cfg_fail(c, "appCheck.debugTokens must be \"any\" or \"registered\"");
    }
    p->explicit_keys |= 1U << (unsigned)FEMU_DEVDEF_APPCHECK_DEBUG_TOKENS;
  }
  if (!appcheck_storage_requests_valid(member(ac, "storageServerRequests"))) {
    return cfg_fail(c, "appCheck.storageServerRequests must be \"loopback\" or \"capability\"");
  }
  if (!read_appcheck_tokens(c, ac)) return false;
  const femu_json_val_t *apps = member(ac, "apps");
  if (!read_appcheck_apps(c, apps)) return false;
  if (!read_appcheck_services(c, member(ac, "services"), enabled != NULL && enabled->u.bool_val)) return false;
  if (!read_appcheck_bindings(c, apps, arena)) return false;
  p->appcheck_debug_tokens = tokens;
  p->appcheck_block = true;
  femu_slice_t block;
  if (femu_json_write(ac, arena, &block) != FEMU_JSON_OK) return cfg_fail(c, "out of memory");
  static const char k_head[] = "{\"appCheck\":";
  size_t n = sizeof(k_head) - 1U + block.len + 1U;
  char *doc = (char *)malloc(n + 1U);
  if (doc == NULL) return cfg_fail(c, "out of memory");
  memcpy(doc, k_head, sizeof(k_head) - 1U);
  memcpy(doc + sizeof(k_head) - 1U, block.ptr, block.len);
  doc[n - 1U] = '}';
  doc[n] = '\0';
  c->cfg->appcheck_json = doc;
  return true;
}

/* `firebaseJson` (reference `config.rs` `firebase_json_reference` 4941, checked right after the unknown keys): a
 * non-empty string, kept as written for the caller to read. */
/* --- Pub/Sub and the Realtime Database (reference `config.rs` `parse_pubsub` 5841-5927, `parse_database` 5789-5815) --- */

/* Which of `first` or `second` the string `v` spells: 0 or 1, or 2 for anything else (a non-string included). */
static unsigned two_way(const femu_json_val_t *v, const char *first, const char *second) {
  if (v->kind != FEMU_JSON_STRING) return 2U;
  if (femu_slice_eq(v->u.str_val, femu_slice_from_cstr(first))) return 0U;
  return femu_slice_eq(v->u.str_val, femu_slice_from_cstr(second)) ? 1U : 2U;
}

/* The arena that keeps the `pubsub` section's strings, made on first use. */
static femu_arena_t *pubsub_storage(cfg_ctx_t *c) {
  if (c->cfg->pubsub_storage != NULL) return c->cfg->pubsub_storage;
  femu_arena_t *arena = (femu_arena_t *)malloc(sizeof(*arena));
  if (arena == NULL) return NULL;
  if (!femu_arena_init(arena, 1024U)) {
    free(arena);
    return NULL;
  }
  c->cfg->pubsub_storage = arena;
  return arena;
}

/* A NUL-terminated copy of `s` in the `pubsub` arena (`NULL` when out of memory). */
static char *pubsub_copy(cfg_ctx_t *c, femu_slice_t s) {
  femu_arena_t *arena = pubsub_storage(c);
  char *copy = arena != NULL ? (char *)femu_arena_alloc(arena, s.len + 1U) : NULL;
  if (copy == NULL) return NULL;
  if (s.len > 0U) memcpy(copy, s.ptr, s.len);
  copy[s.len] = '\0';
  return copy;
}

static int compare_eventarc_scopes(const void *a, const void *b) {
  return femu_slice_cmp(*(const femu_slice_t *)a, *(const femu_slice_t *)b);
}

static bool read_eventarc(cfg_ctx_t *c, const femu_json_val_t *root, femu_arena_t *arena) {
  const femu_json_val_t *section = member(root, "eventarc");
  if (!section) return true;
  const char *invalid = "eventarc.oauthCredentials must map lowercase SHA-256 digests to objects containing unique nonempty string scopes";
  if (section->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "%s", invalid);
  if (!check_known(c, "eventarc", section, k_eventarc_keys, COUNT_OF(k_eventarc_keys))) return false;
  femu_profile_t *p = &c->cfg->profile;
  bool strict = p->kind == FEMU_PROFILE_STRICT;
  const femu_json_val_t *auth = member(section, "authentication");
  if (auth) {
    bool production = auth->kind == FEMU_JSON_STRING && femu_slice_eq(auth->u.str_val, femu_slice_from_cstr("production"));
    if (!production && (auth->kind != FEMU_JSON_STRING || !femu_slice_eq(auth->u.str_val, femu_slice_from_cstr("permissive"))))
      return cfg_fail(c, "eventarc.authentication must be \"permissive\" or \"production\"");
    if (production && !strict) return cfg_fail(c, "eventarc.authentication \"production\" requires the strict profile");
    p->eventarc_authentication_production = production;
    p->explicit_keys |= 1U << (unsigned)FEMU_DEVDEF_EVENTARC_AUTHENTICATION;
  }
  const femu_json_val_t *catalog = member(section, "oauthCredentials");
  if (!catalog) return true;
  if (strict) {
    if (auth && !p->eventarc_authentication_production)
      return cfg_fail(c, "eventarc.oauthCredentials requires eventarc.authentication \"production\"");
    p->eventarc_authentication_production = true;
    p->eventarc_from_credentials = !auth;
  }
  if (catalog->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "%s", invalid);
  size_t ccount = catalog->u.object_val.count;
  femu_arena_t *a_store = auth_arena(c);
  femu_eventarc_oauth_cred_t *creds =
      ccount && a_store ? (femu_eventarc_oauth_cred_t *)femu_arena_alloc(a_store, ccount * sizeof(*creds)) : NULL;
  if (ccount && !creds) return cfg_fail(c, "out of memory");
  for (size_t i = 0; i < ccount; ++i) {
    femu_slice_t digest = catalog->u.object_val.members[i].key;
    const femu_json_val_t *entry = catalog->u.object_val.members[i].value;
    if (digest.len != 64 || entry->kind != FEMU_JSON_OBJECT || entry->u.object_val.count != 1)
      return cfg_fail(c, "%s", invalid);
    for (size_t j = 0; j < digest.len; ++j) {
      uint8_t ch = digest.ptr[j];
      if (!(ch >= '0' && ch <= '9') && !(ch >= 'a' && ch <= 'f')) return cfg_fail(c, "%s", invalid);
    }
    for (size_t j = 0; j < 32U; ++j) {
      uint8_t hi = digest.ptr[j * 2U];
      uint8_t lo = digest.ptr[j * 2U + 1U];
      uint8_t hv = (uint8_t)(hi >= 'a' ? (hi - 'a' + 10U) : (hi - '0'));
      uint8_t lv = (uint8_t)(lo >= 'a' ? (lo - 'a' + 10U) : (lo - '0'));
      creds[i].digest[j] = (uint8_t)((hv << 4) | lv);
    }
    creds[i].has_cloud_platform = false;
    const femu_json_val_t *scopes = member(entry, "scopes");
    if (!scopes || scopes->kind != FEMU_JSON_ARRAY) return cfg_fail(c, "%s", invalid);
    size_t n = scopes->u.array_val.count;
    if (!n) continue;
    femu_slice_t *names = femu_arena_alloc(arena, n * sizeof(*names));
    if (!names) return cfg_fail(c, "out of memory");
    for (size_t j = 0; j < n; ++j) {
      const femu_json_val_t *scope = &scopes->u.array_val.items[j];
      if (scope->kind != FEMU_JSON_STRING || !scope->u.str_val.len) return cfg_fail(c, "%s", invalid);
      names[j] = scope->u.str_val;
      if (femu_slice_eq(scope->u.str_val, femu_slice_from_cstr("https://www.googleapis.com/auth/cloud-platform"))) {
        creds[i].has_cloud_platform = true;
      }
    }
    qsort(names, n, sizeof(*names), compare_eventarc_scopes);
    for (size_t j = 1; j < n; ++j)
      if (femu_slice_eq(names[j - 1], names[j])) return cfg_fail(c, "%s", invalid);
  }
  p->eventarc_oauth_configured = true;
  p->eventarc_oauth_creds = creds;
  p->eventarc_oauth_count = ccount;
  return true;
}

/* `pubsub.authentication`: only `localBearerToken`, a non-empty string. The token is a secret, so no message
 * repeats it. */
static bool read_pubsub_authentication(cfg_ctx_t *c, const femu_json_val_t *v) {
  if (v->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "pubsub.authentication must be an object");
  if (!check_known(c, "pubsub.authentication", v, k_pubsub_authentication_keys,
                   COUNT_OF(k_pubsub_authentication_keys))) {
    return false;
  }
  const femu_json_val_t *token = member(v, "localBearerToken");
  if (token == NULL || token->kind != FEMU_JSON_STRING || token->u.str_val.len == 0U) {
    return cfg_fail(c, "pubsub.authentication.localBearerToken must be a nonempty string");
  }
  c->cfg->pubsub_local_bearer_token = pubsub_copy(c, token->u.str_val);
  return c->cfg->pubsub_local_bearer_token != NULL || cfg_fail(c, "out of memory");
}

/* `pubsub.projectNumbers`: a project ID Pub/Sub accepts (`name::validate_project`) to a positive decimal string of
 * at most 20 digits without a leading zero. */
static bool read_pubsub_project_numbers(cfg_ctx_t *c, const femu_json_val_t *v) {
  if (v->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "pubsub.projectNumbers must be an object");
  size_t count = v->u.object_val.count;
  femu_arena_t *arena = pubsub_storage(c);
  femu_config_project_number_t *rows =
      arena != NULL ? (femu_config_project_number_t *)femu_arena_alloc(arena, (count + 1U) * sizeof(*rows)) : NULL;
  if (rows == NULL) return cfg_fail(c, "out of memory");
  for (size_t i = 0U; i < count; i++) {
    femu_slice_t project = v->u.object_val.members[i].key;
    femu_ps_error_t why;
    femu_ps_error_init(&why);
    bool project_ok = femu_ps_validate_project(project, &why);
    femu_ps_error_reset(&why);
    if (!project_ok) return cfg_fail(c, "pubsub.projectNumbers contains an invalid project ID");
    const femu_json_val_t *n = v->u.object_val.members[i].value;
    bool number_ok = n->kind == FEMU_JSON_STRING && n->u.str_val.len > 0U && n->u.str_val.len <= 20U &&
                     n->u.str_val.ptr[0] != '0';
    for (size_t k = 0U; number_ok && k < n->u.str_val.len; k++) {
      number_ok = n->u.str_val.ptr[k] >= '0' && n->u.str_val.ptr[k] <= '9';
    }
    if (!number_ok) {
      return cfg_fail(c, "pubsub.projectNumbers values must be positive decimal strings of at most 20 digits");
    }
    const char *project_copy = pubsub_copy(c, project);
    const char *number_copy = pubsub_copy(c, n->u.str_val);
    if (project_copy == NULL || number_copy == NULL) return cfg_fail(c, "out of memory");
    rows[i].project = femu_slice_from_bytes((const uint8_t *)project_copy, project.len);
    rows[i].number = femu_slice_from_bytes((const uint8_t *)number_copy, n->u.str_val.len);
  }
  c->cfg->pubsub_project_numbers = rows;
  c->cfg->pubsub_project_number_count = count;
  return true;
}

static bool read_pubsub(cfg_ctx_t *c, const femu_json_val_t *root) {
  femu_config_t *cfg = c->cfg;
  femu_profile_t *p = &cfg->profile;
  bool strict = p->kind == FEMU_PROFILE_STRICT;
  const femu_json_val_t *ps = member(root, "pubsub");
  if (ps == NULL) return true;
  if (ps->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "pubsub must be an object, found %s", kind_phrase(ps));
  if (!check_known(c, "pubsub", ps, k_pubsub_keys, COUNT_OF(k_pubsub_keys))) return false;
  const femu_json_val_t *v = member(ps, "authentication");
  if (v != NULL && !read_pubsub_authentication(c, v)) return false;
  const femu_json_val_t *dead_letter = member(ps, "deadLetterAuthorization");
  if (dead_letter != NULL) {
    unsigned mode = two_way(dead_letter, "implicit", "iam");
    if (mode == 2U) return cfg_fail(c, "pubsub.deadLetterAuthorization must be \"implicit\" or \"iam\"");
    if (mode == 1U && !strict) return cfg_fail(c, "pubsub.deadLetterAuthorization \"iam\" requires the strict profile");
    p->pubsub_dead_letter_iam = mode == 1U;
    p->explicit_keys |= 1U << (unsigned)FEMU_DEVDEF_PUBSUB_DEAD_LETTER_AUTHORIZATION;
  }
  v = member(ps, "restNegativeCache");
  if (v != NULL) {
    unsigned mode = two_way(v, "off", "production");
    if (mode == 2U) return cfg_fail(c, "pubsub.restNegativeCache must be \"off\" or \"production\"");
    if (mode == 1U && !strict) return cfg_fail(c, "pubsub.restNegativeCache \"production\" requires the strict profile");
    cfg->pubsub_rest_negative_cache_production = mode == 1U;
    p->pubsub_rest_negative_cache = mode == 1U;
  }
  v = member(ps, "projectNumbers");
  if (v != NULL) {
    if (!read_pubsub_project_numbers(c, v)) return false;
    /* The numbers only name the service agent a grant is for, so naming one asks for production's rule unless
     * the key above says otherwise. */
    if (dead_letter == NULL && strict && cfg->pubsub_project_number_count > 0U) {
      p->pubsub_dead_letter_iam = true;
      p->pubsub_dead_letter_from_project_numbers = true;
    }
  }
  v = member(ps, "pushMinimumRedeliveryIntervalMillis");
  if (v != NULL) {
    if (v->kind != FEMU_JSON_INT64 || v->u.int64_val < 0) {
      return cfg_fail(c, "pubsub.pushMinimumRedeliveryIntervalMillis must be a non-negative integer");
    }
    if (v->u.int64_val > FEMU_CONFIG_PUBSUB_PUSH_REDELIVERY_MAX_MILLIS) {
      return cfg_fail(c, "pubsub.pushMinimumRedeliveryIntervalMillis must not exceed %d",
                      FEMU_CONFIG_PUBSUB_PUSH_REDELIVERY_MAX_MILLIS);
    }
    cfg->pubsub_push_minimum_redelivery_interval_millis = v->u.int64_val;
  }
  return true;
}

/* `database.defaultAccess`: `locked` refuses what the official emulator allows, so it requires the strict profile. */
static bool read_database(cfg_ctx_t *c, const femu_json_val_t *root) {
  femu_profile_t *p = &c->cfg->profile;
  const femu_json_val_t *d = member(root, "database");
  if (d == NULL) return true;
  if (d->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "database must be an object");
  for (size_t i = 0U; i < d->u.object_val.count; i++) {
    femu_slice_t key = d->u.object_val.members[i].key;
    if (!femu_slice_eq(key, femu_slice_from_cstr("defaultAccess"))) {
      char quoted[160];
      debug_quote(key, quoted, sizeof(quoted));
      return cfg_fail(c, "database: unknown key %s", quoted);
    }
  }
  const femu_json_val_t *v = member(d, "defaultAccess");
  if (v == NULL) return true;
  unsigned mode = two_way(v, "open", "locked");
  if (mode == 2U) return cfg_fail(c, "database.defaultAccess must be \"open\" or \"locked\"");
  if (mode == 1U && p->kind != FEMU_PROFILE_STRICT) {
    return cfg_fail(c, "database.defaultAccess \"locked\" requires the strict profile");
  }
  p->database_default_access_locked = mode == 1U;
  p->explicit_keys |= 1U << (unsigned)FEMU_DEVDEF_DATABASE_DEFAULT_ACCESS;
  return true;
}

static bool read_firebase_json_reference(cfg_ctx_t *c, const femu_json_val_t *root) {
  const femu_json_val_t *v = member(root, "firebaseJson");
  if (v == NULL) return true;
  if (v->kind != FEMU_JSON_STRING) return cfg_fail(c, "firebaseJson must be a string");
  if (v->u.str_val.len == 0U) return cfg_fail(c, "firebaseJson must not be empty");
  if (v->u.str_val.len >= sizeof(c->cfg->firebase_json)) {
    return cfg_fail(c, "firebaseJson is longer than %zu bytes", sizeof(c->cfg->firebase_json) - 1U);
  }
  if (memchr(v->u.str_val.ptr, '\0', v->u.str_val.len) != NULL) {
    return cfg_fail(c, "firebaseJson must not contain NUL bytes");
  }
  memcpy(c->cfg->firebase_json, v->u.str_val.ptr, v->u.str_val.len);
  c->cfg->firebase_json[v->u.str_val.len] = '\0';
  return true;
}

#define FEMU_SCHEMA_PREFIX "https://raw.githubusercontent.com/fireemu/fireemu/"
#define FEMU_SCHEMA_SUFFIX "/spec/config/fireemu.schema.json"
#define FEMU_SCHEMA_MAIN FEMU_SCHEMA_PREFIX "main" FEMU_SCHEMA_SUFFIX

static bool config_accepts_schema(femu_slice_t url) {
  if (femu_slice_eq(url, femu_slice_from_cstr(FEMU_SCHEMA_MAIN)) ||
      femu_slice_eq(url, femu_slice_from_cstr("https://fireemu.dev" FEMU_SCHEMA_SUFFIX))) return true;
  const size_t prefix = sizeof(FEMU_SCHEMA_PREFIX) - 1U;
  const size_t suffix = sizeof(FEMU_SCHEMA_SUFFIX) - 1U;
  if (url.len <= prefix + suffix || memcmp(url.ptr, FEMU_SCHEMA_PREFIX, prefix) != 0 ||
      memcmp(url.ptr + url.len - suffix, FEMU_SCHEMA_SUFFIX, suffix) != 0 ||
      url.ptr[prefix] != 'v') return false;
  return femu_config_release_number(url.ptr + prefix + 1U, url.len - prefix - suffix - 1U);
}

static bool read_network(cfg_ctx_t *c, const femu_json_val_t *root) {
  const femu_json_val_t *net = member(root, "network");
  if (net == NULL) return true;
  if (net->kind != FEMU_JSON_OBJECT) {
    return cfg_fail(c, "network must be an object");
  }
  if (!check_known(c, "network", net, k_network_keys, COUNT_OF(k_network_keys))) return false;
  const femu_json_val_t *allow_nl = member(net, "allowNonLoopbackHosts");
  if (allow_nl != NULL) {
    if (allow_nl->kind != FEMU_JSON_BOOL) {
      return cfg_fail(c, "network.allowNonLoopbackHosts must be a boolean");
    }
    c->cfg->allow_non_loopback_hosts = allow_nl->u.bool_val;
    c->cfg->host_policy.single_label = allow_nl->u.bool_val;
  }
  const femu_json_val_t *ah = member(net, "allowedHosts");
  if (ah != NULL) {
    if (ah->kind != FEMU_JSON_ARRAY) {
      return cfg_fail(c, "network.allowedHosts must be an array of strings");
    }
    c->cfg->host_policy.count = 0U;
    for (size_t i = 0U; i < ah->u.array_val.count; i++) {
      const femu_json_val_t *item = &ah->u.array_val.items[i];
      if (item->kind != FEMU_JSON_STRING) {
        return cfg_fail(c, "network.allowedHosts[%zu] must be a string", i);
      }
      femu_host_entry_t entry;
      femu_host_parse_err_t perr = femu_host_parse_entry(item->u.str_val.ptr, item->u.str_val.len, &entry);
      if (perr != FEMU_HOST_PARSE_OK) {
        char quoted[160];
        debug_quote(item->u.str_val, quoted, sizeof(quoted));
        if (perr == FEMU_HOST_PARSE_ERR_IP) {
          return cfg_fail(c, "network.allowedHosts[%zu]: %s is an IP address: every IP address is already admitted", i,
                          quoted);
        }
        return cfg_fail(c,
                        "network.allowedHosts[%zu]: %s is not a host name: write a name without scheme, port or path "
                        "(letters, digits, '-', '_' and '.'), a name with a leading '.' for a domain and its "
                        "subdomains, or \"*\"",
                        i, quoted);
      }
      if (!femu_host_policy_push(&c->cfg->host_policy, &entry)) {
        return cfg_fail(c, "out of memory");
      }
    }
  }
  return true;
}

static bool validate_document(cfg_ctx_t *c, const femu_json_val_t *root, femu_arena_t *arena) {
  if (root->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "config must be a JSON object");
  for (size_t i = 0U; i < root->u.object_val.count; i++) {
    femu_slice_t key = root->u.object_val.members[i].key;
    if (!key_in(key, k_top_level, COUNT_OF(k_top_level))) {
      char quoted[160];
      debug_quote(key, quoted, sizeof(quoted));
      return cfg_fail(c, "unknown config key %s", quoted);
    }
  }
  const femu_json_val_t *schema = member(root, "$schema");
  if (schema != NULL && (schema->kind != FEMU_JSON_STRING || !config_accepts_schema(schema->u.str_val))) {
    return cfg_fail(c, "$schema must be the schema location of a release such as \"" FEMU_SCHEMA_MAIN "\"");
  }
  if (!read_firebase_json_reference(c, root)) return false;
  const femu_json_val_t *version = member(root, "schemaVersion");
  if (version == NULL || version->kind != FEMU_JSON_INT64 || version->u.int64_val != 1) {
    return cfg_fail(c, "schemaVersion must be 1");
  }
  if (!read_profile(c, root)) return false;
  if (!read_limits(c, root)) return false;
  const femu_json_val_t *bind = member(root, "bind");
  if (bind) {
    if (bind->kind != FEMU_JSON_STRING) return cfg_fail(c, "bind must be a string, found %s", kind_phrase(bind));
    if (two_way(bind, "127.0.0.1", "localhost") == 2 && two_way(bind, "::1", "[::1]") == 2) {
      char quoted[160];
      debug_quote(bind->u.str_val, quoted, sizeof(quoted));
      return cfg_fail(c, "bind %s: only loopback hosts are accepted (127.0.0.1, localhost, ::1); fireemu serves without a credential on loopback, so a routable host such as 0.0.0.0 or :: is refused rather than exposing the suite to the network", quoted);
    }
  }
  if (!read_network(c, root)) return false;
  if (!read_firestore(c, root) || !read_projects(c, root)) return false;
  if (!read_daemon(c, root) || !read_rules(c, root) || !read_storage(c, root) || !read_functions(c, root) ||
      !read_events(c, root)) return false;
  if (!read_eventarc(c, root, arena)) return false;
  if (!read_pubsub(c, root) || !read_database(c, root) || !read_scheduler(c, root)) return false;
  if (!read_hosting(c, root)) return false;
  for (size_t i = 0U; i < COUNT_OF(k_sections_after_database); i++) {
    if (!read_unimplemented_section(c, root, &k_sections_after_database[i])) return false;
  }
  if (!read_remote_config(c, root) || !read_auth(c, root, arena) || !read_appcheck(c, root, arena)) return false;
  if (!read_schema_numbers(c, root)) return false;
  /* Only explicit edition/catalog pairs constrain each other. */
  if (member(member(root, "firestore"), "edition")) {
    const femu_json_val_t *limits = member(root, "limits");
    const femu_json_val_t *catalog = member(limits, "catalog"), *query = member(limits, "queryCatalog");
    bool enterprise = c->cfg->profile.firestore_enterprise;
    if (catalog && !femu_config_catalog_id(catalog->u.str_val, enterprise ? "firestore-enterprise-native-" : "firestore-standard-"))
      return cfg_fail(c, "limits.catalog \"%.*s\" does not belong to firestore.edition \"%s\"",
                      (int)catalog->u.str_val.len, (const char *)catalog->u.str_val.ptr, enterprise ? "enterprise" : "standard");
    if (!enterprise && query && query->kind == FEMU_JSON_NULL)
      return cfg_fail(c, "firestore.edition \"standard\" needs a limits.queryCatalog; remove the key to leave it unset");
    if (enterprise && query && query->kind == FEMU_JSON_STRING)
      return cfg_fail(c, "firestore.edition \"enterprise\" cannot use the Standard query catalog \"%.*s\"; use null",
                      (int)query->u.str_val.len, (const char *)query->u.str_val.ptr);
  }
  const femu_json_val_t *limits = member(root, "limits");
  static const char *const keys[] = {"bind", "limits.catalog", "limits.queryCatalog", "limits.rulesCatalog", "limits.enforcement"};
  _Static_assert(COUNT_OF(keys) == COUNT_OF(c->cfg->ineffective), "ineffective selector capacity");
  for (size_t i = 0; i < COUNT_OF(keys); ++i) {
    if (!(i ? member(limits, keys[i] + 7) : bind)) continue;
    c->cfg->ineffective[c->cfg->ineffective_count++] = keys[i];
    cfg_note(c, "%s" FEMU_CONFIG_NO_EFFECT, keys[i]);
  }
  return true;
}

static void collect_note(void *context, const char *text) {
  femu_ps_buf_bytes(context, text, strlen(text) + 1U);
}

/* An invalid document reports only its error, even if earlier sections produced notes. */
static bool finish_notes(cfg_ctx_t *c, femu_ps_buf_t *pending, bool valid) {
  if (valid && pending->failed) valid = cfg_fail(c, "out of memory");
  if (valid) {
    size_t at = 0U;
    while (at < pending->len) {
      c->note(c->note_ctx, pending->ptr + at);
      at = femu_config_note_next((const uint8_t *)pending->ptr, pending->len, at);
    }
  }
  femu_ps_buf_free(pending);
  return valid;
}

static bool read_document(cfg_ctx_t *c, const femu_json_val_t *root, femu_arena_t *arena) {
  if (c->note == NULL) return validate_document(c, root, arena);
  femu_ps_buf_t pending;
  femu_ps_buf_init(&pending);
  cfg_ctx_t staged = *c;
  staged.note = collect_note;
  staged.note_ctx = &pending;
  bool valid = validate_document(&staged, root, arena);
  return finish_notes(c, &pending, valid);
}

void femu_config_destroy(femu_config_t *cfg) {
  if (cfg->functions_runner != NULL) {
    for (size_t i = 0U; cfg->functions_runner[i] != NULL; i++) free(cfg->functions_runner[i]);
    free(cfg->functions_runner);
    cfg->functions_runner = NULL;
  }
  free(cfg->appcheck_json);
  cfg->appcheck_json = NULL;
  femu_storage_settings_free(cfg->storage_settings);
  cfg->storage_settings = NULL;
  femu_host_policy_destroy(&cfg->host_policy);
  if (cfg->auth_arena != NULL) {
    femu_arena_destroy(cfg->auth_arena);
    free(cfg->auth_arena);
    cfg->auth_arena = NULL;
  }
  if (cfg->pubsub_storage != NULL) {
    femu_arena_destroy(cfg->pubsub_storage);
    free(cfg->pubsub_storage);
    cfg->pubsub_storage = NULL;
  }
  cfg->pubsub_local_bearer_token = NULL;
  cfg->pubsub_project_numbers = NULL;
  cfg->pubsub_project_number_count = 0U;
}

static bool config_parse_document(femu_slice_t text, bool is_toml, const char *label, cfg_ctx_t *c,
                                  femu_arena_t *inspection_arena, femu_json_val_t *inspection_root) {
  femu_config_t *out = c->cfg;
  /* The snapshot bridge only needs the syntax tree, without runtime settings. */
  if (out != NULL) {
    memset(out, 0, sizeof(*out));
    femu_profile_init(&out->profile);
    femu_profile_set(&out->profile, FEMU_PROFILE_STRICT);
    femu_profile_set_production_exact(&out->profile, false);
    out->ttl_sweep_seconds = 86400;
    out->history_bytes = 1073741824;
    out->require_demo_prefix = true;
    out->pubsub_push_minimum_redelivery_interval_millis = FEMU_CONFIG_PUBSUB_PUSH_REDELIVERY_DEFAULT_MILLIS;
  }
  if (text.len > FEMU_CONFIG_MAX_BYTES) return cfg_fail(c, "config is larger than %u bytes", FEMU_CONFIG_MAX_BYTES);
  if (!is_toml && text.len > 0U && memchr(text.ptr, '\0', text.len) != NULL) return cfg_fail(c, "config holds a NUL byte");
  femu_arena_t scratch;
  femu_arena_t *arena = inspection_arena != NULL ? inspection_arena : &scratch;
  if (inspection_arena == NULL && !femu_arena_init(arena, 65536U)) return cfg_fail(c, "out of memory");
  femu_slice_t json = text;
  bool ok = true;
  if (inspection_arena != NULL && !is_toml && text.len > 0U) {
    uint8_t *copy = (uint8_t *)femu_arena_alloc(arena, text.len);
    if (copy == NULL) ok = cfg_fail(c, "out of memory");
    else {
      memcpy(copy, text.ptr, text.len);
      json = femu_slice_from_bytes(copy, text.len);
    }
  }
  if (is_toml) {
    /* The CLI prints its escaped path once, followed immediately by a source position when present. */
    ok = femu_config_toml_to_json(text, c->detail != NULL ? "" : label, arena, &json, c->err, c->err_cap);
    /* A TOML document with a NUL byte is refused with the TOML reader's own position and words, as the reference
     * reports it. Should the reader ever accept one, the document is still refused here: nothing with a NUL byte is
     * used. */
    if (ok && text.len > 0U && memchr(text.ptr, '\0', text.len) != NULL) ok = cfg_fail(c, "config holds a NUL byte");
  }
  femu_json_val_t root;
  femu_json_parse_opts_t opts = {32U, false};
  /* TOML integer tokens are already normalized to decimal. JSON -0 retains its floating-point kind. */
  if (ok && femu_json_parse_preserve_number_kinds_ex(json, arena, opts, &root) != FEMU_JSON_OK) {
    ok = cfg_fail(c, "config does not parse");
  }
  if (ok && !out && is_toml && !member(&root, "schemaVersion"))
    ok = cfg_fail(c, "a TOML configuration must set schemaVersion = 1 (firebase.json is JSON only)");
  if (ok && out != NULL) ok = read_document(c, &root, arena);
  if (ok && inspection_root != NULL) *inspection_root = root;
  if (inspection_arena == NULL) femu_arena_destroy(arena);
  if (!ok && out != NULL) femu_config_destroy(out);
  return ok;
}

bool femu_config_parse(femu_slice_t text, bool is_toml, const char *label, femu_config_t *out,
                       femu_config_note_fn_t note, void *note_ctx, char *err, size_t err_cap) {
  cfg_ctx_t c = {out, err, err_cap, note, note_ctx, NULL, false};
  return config_parse_document(text, is_toml, label, &c, NULL, NULL);
}

static bool ends_with_toml(const char *path) {
  size_t n = strlen(path);
  if (n < 5U) return false;
  const char *ext = path + n - 5U;
  static const char k_ext[] = ".toml";
  for (size_t i = 0U; i < 5U; i++) {
    char ch = ext[i];
    if (ch >= 'A' && ch <= 'Z') ch = (char)(ch - 'A' + 'a');
    if (ch != k_ext[i]) return false;
  }
  return true;
}

static bool config_load_document(const char *path, cfg_ctx_t *c, femu_arena_t *inspection_arena,
                                 femu_json_val_t *inspection_root) {
  if (c->cfg != NULL) {
    memset(c->cfg, 0, sizeof(*c->cfg));
    femu_profile_init(&c->cfg->profile);
  }
  FILE *fp = fopen(path, "rb");
  if (fp == NULL) return cfg_fail(c, "cannot read: %s", strerror(errno));
  char *buf = (char *)malloc((size_t)FEMU_CONFIG_MAX_BYTES + 1U);
  if (buf == NULL) {
    fclose(fp);
    return cfg_fail(c, "out of memory");
  }
  size_t n = fread(buf, 1U, (size_t)FEMU_CONFIG_MAX_BYTES + 1U, fp);
  bool read_failed = ferror(fp) != 0;
  fclose(fp);
  bool ok = read_failed ? cfg_fail(c, "cannot read: I/O error")
                        : config_parse_document(femu_slice_from_bytes((const uint8_t *)buf, n), ends_with_toml(path), path,
                                            c, inspection_arena, inspection_root);
  free(buf);
  return ok;
}

bool femu_config_load(const char *path, femu_config_t *out, femu_config_note_fn_t note, void *note_ctx,
                      char *err, size_t err_cap) {
  cfg_ctx_t c = {out, err, err_cap, note, note_ctx, NULL, false};
  return config_load_document(path, &c, NULL, NULL);
}

bool femu_config_load_for_show(const char *path, femu_config_t *out, femu_arena_t *arena, femu_json_val_t *document,
                               char *err, size_t err_cap) {
  cfg_ctx_t c = {out, err, err_cap, NULL, NULL, NULL, true};
  return config_load_document(path, &c, arena, document);
}

char *femu_config_display_path(const char *path) {
  femu_ps_buf_t label;
  femu_ps_buf_init(&label);
  cfg_diagnostic_text(&label, femu_slice_from_cstr(path));
  if (label.failed) femu_ps_buf_free(&label);
  return label.ptr;
}

static bool inspect_cli(const char *path, femu_config_t *out, femu_config_note_fn_t note, void *note_ctx,
                        femu_arena_t *arena, femu_json_val_t *document, const femu_slice_t *input, const char *hint) {
  char err[512] = {0};
  femu_ps_buf_t detail;
  femu_ps_buf_init(&detail);
  cfg_ctx_t c = {out, err, sizeof(err), note, note_ctx, &detail, document != NULL};
  bool ok = input == NULL ? config_load_document(path, &c, arena, document)
                          : config_parse_document(*input, ends_with_toml(path), path, &c, arena, document);
  if (!ok) {
    char *label = femu_config_display_path(path);
    const char *message = detail.failed ? "out of memory" : (detail.ptr != NULL ? detail.ptr : err);
    const char *separator = message == err && err[0] == ':' ? "" : ": ";
    fprintf(stderr, "error: %s%s%s%s\n", label == NULL ? "" : label, separator, message, hint);
    free(label);
  }
  femu_ps_buf_free(&detail);
  return ok;
}

bool femu_config_read_raw_cli(const char *path, femu_arena_t *arena, femu_json_val_t *document) {
  return inspect_cli(path, NULL, NULL, NULL, arena, document, NULL, "");
}

bool femu_config_load_cli(const char *path, femu_config_t *out, femu_config_note_fn_t note, void *note_ctx,
                          femu_arena_t *arena, femu_json_val_t *document) {
  return inspect_cli(path, out, note, note_ctx, arena, document, NULL, "");
}

bool femu_config_inspect_text(const char *path, femu_slice_t input, femu_config_t *out, femu_arena_t *arena,
                              femu_json_val_t *document, const char *hint) {
  return inspect_cli(path, out, NULL, NULL, arena, document, &input, hint);
}

/* --- TOML subset --- */

#include "femu_toml_datetime.h"
#include "femu_toml_number.h"
#include "femu_toml_text.h"

#define TOML_MAX_DEPTH 32U

typedef enum { TOML_VALUE, TOML_TABLE, TOML_TABLE_ARRAY } toml_kind_t;

/* The kind of the last value parsed; the names follow the reference's "cannot extend value of type" diagnostics. */
typedef enum {
  TOML_V_STRING,
  TOML_V_INTEGER,
  TOML_V_FLOAT,
  TOML_V_BOOLEAN,
  TOML_V_DATETIME,
  TOML_V_ARRAY,
  TOML_V_TABLE
} toml_value_kind_t;

static const char *const k_toml_value_kind_names[] = {"string", "integer", "float", "boolean", "datetime", "array",
                                                       "inline table"};

typedef struct {
  size_t at;
  char message[160];
} toml_conversion_error_t;

typedef struct toml_node {
  femu_slice_t key;
  toml_kind_t kind;
  bool header_defined;     /* opened by its own `[header]` */
  bool dotted;             /* created by a dotted key; only such tables take more dotted keys */
  uint8_t value_kind;      /* a leaf's `toml_value_kind_t`, for diagnostics */
  femu_slice_t value_json; /* a leaf's value */
  toml_conversion_error_t *conversion_error;
  struct toml_node *first;
  struct toml_node *last;
  struct toml_node *next;
} toml_node_t;

/* A growable output buffer (heap; copied into the arena when done). */
typedef struct {
  char *buf;
  size_t len;
  size_t cap;
  bool oom;
  toml_conversion_error_t *conversion_error;
} toml_buf_t;

static void tb_put(toml_buf_t *b, const void *src, size_t n) {
  if (b->oom || n == 0U) return;
  if (b->len + n + 1U > b->cap) {
    size_t cap = b->cap == 0U ? 256U : b->cap;
    while (cap < b->len + n + 1U) cap *= 2U;
    char *nb = (char *)realloc(b->buf, cap);
    if (nb == NULL) {
      b->oom = true;
      return;
    }
    b->buf = nb;
    b->cap = cap;
  }
  memcpy(b->buf + b->len, src, n);
  b->len += n;
  b->buf[b->len] = '\0';
}

static void tb_puts(toml_buf_t *b, const char *s) {
  tb_put(b, s, strlen(s));
}

/* `bytes` as a JSON string (they are valid UTF-8: the document was checked). */
static void tb_put_json_string(toml_buf_t *b, femu_slice_t bytes) {
  tb_puts(b, "\"");
  for (size_t i = 0U; i < bytes.len; i++) {
    uint8_t ch = bytes.ptr[i];
    if (ch == '"' || ch == '\\') {
      char esc[2] = {'\\', (char)ch};
      tb_put(b, esc, 2U);
    } else if (ch < 0x20U || ch == 0x7FU) {
      char esc[8];
      (void)snprintf(esc, sizeof(esc), "\\u%04x", (unsigned)ch);
      tb_puts(b, esc);
    } else {
      tb_put(b, &ch, 1U);
    }
  }
  tb_puts(b, "\"");
}

typedef struct {
  const uint8_t *s;
  size_t len;
  size_t pos;
  const char *label;
  char *err;
  size_t err_cap;
  femu_arena_t *arena;
  bool failed;
  bool nonfinite;
  bool datetime;       /* a datetime value was read (refused after parsing, like the reference) */
  bool only_datetimes; /* re-parse that marks only datetimes, to tell which special value is reported */
  uint8_t value_kind;  /* `toml_value_kind_t` of the value just read */
} toml_t;

static bool toml_fail_at(toml_t *t, size_t at, const char *fmt, ...) {
  if (t->failed) return false;
  t->failed = true;
  size_t line = 1U, col = 1U;
  for (size_t i = 0U; i < at && i < t->len; i++) {
    if (t->s[i] == '\n') {
      line++;
      col = 1U;
    } else if ((t->s[i] & 0xc0U) != 0x80U) {
      col++;
    }
  }
  if (t->err != NULL && t->err_cap > 0U) {
    char why[256];
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(why, sizeof(why), fmt, ap);
    va_end(ap);
    (void)snprintf(t->err, t->err_cap, "%s:%zu:%zu: %s", t->label, line, col, why);
  }
  return false;
}

static int toml_peek(const toml_t *t, size_t ahead) {
  return t->pos + ahead < t->len ? (int)t->s[t->pos + ahead] : -1;
}

static void toml_skip_spaces(toml_t *t) {
  while (t->pos < t->len && (t->s[t->pos] == ' ' || t->s[t->pos] == '\t')) t->pos++;
}

static bool toml_comment(toml_t *t) {
  if (toml_peek(t, 0U) != '#') return true;
  t->pos++;
  while (t->pos < t->len) {
    uint8_t ch = t->s[t->pos];
    if (ch == '\n' || ch == '\r') break;
    if (!femu_toml_comment_byte(ch))
      return toml_fail_at(t, t->pos, "invalid comment character, expected printable characters");
    t->pos++;
  }
  return true;
}

static bool toml_skip_line_tail(toml_t *t) {
  toml_skip_spaces(t);
  if (!toml_comment(t)) return false;
  if (toml_peek(t, 0U) == '\r' && femu_toml_break_width('\r', (uint8_t)toml_peek(t, 1U)) == 0U)
    return toml_fail_at(t, t->pos + 1U, "carriage return must be followed by newline, expected newline");
  return true;
}

/* Spaces, a comment, and then the end of the line (or of the document). */
static bool toml_end_of_line(toml_t *t) {
  if (!toml_skip_line_tail(t)) return false;
  if (toml_peek(t, 0U) == '\r') t->pos++;
  if (t->pos < t->len && t->s[t->pos] != '\n') return toml_fail_at(t, t->pos, "unexpected key or value, expected newline, `#`");
  if (t->pos < t->len) t->pos++;
  return true;
}

static bool toml_line_break(toml_t *t) {
  size_t width = femu_toml_break_width((uint8_t)toml_peek(t, 0U), (uint8_t)toml_peek(t, 1U));
  t->pos += width;
  return width != 0U;
}

/* Spaces, newlines and comments inside arrays and inline tables. */
static bool toml_skip_blank(toml_t *t) {
  do {
    if (!toml_skip_line_tail(t)) return false;
  } while (toml_line_break(t));
  return true;
}

static int hex_value(uint8_t ch) {
  if (ch >= '0' && ch <= '9') return ch - '0';
  if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
  if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
  return -1;
}

static void put_utf8(toml_buf_t *b, uint32_t cp) {
  uint8_t u[4];
  size_t n;
  if (cp < 0x80U) {
    u[0] = (uint8_t)cp;
    n = 1U;
  } else if (cp < 0x800U) {
    u[0] = (uint8_t)(0xC0U | (cp >> 6));
    u[1] = (uint8_t)(0x80U | (cp & 0x3FU));
    n = 2U;
  } else if (cp < 0x10000U) {
    u[0] = (uint8_t)(0xE0U | (cp >> 12));
    u[1] = (uint8_t)(0x80U | ((cp >> 6) & 0x3FU));
    u[2] = (uint8_t)(0x80U | (cp & 0x3FU));
    n = 3U;
  } else {
    u[0] = (uint8_t)(0xF0U | (cp >> 18));
    u[1] = (uint8_t)(0x80U | ((cp >> 12) & 0x3FU));
    u[2] = (uint8_t)(0x80U | ((cp >> 6) & 0x3FU));
    u[3] = (uint8_t)(0x80U | (cp & 0x3FU));
    n = 4U;
  }
  tb_put(b, u, n);
}

/* toml_parser collects structural errors before decoding any keys or values. Replay
 * just that pass on failure so successful documents still need only one traversal.
 * Quoted tokens consume escapes without validating them. */
static void toml_scan_string(toml_t *t) {
  uint8_t quote = t->s[t->pos++];
  bool multi = toml_peek(t, 0U) == quote && toml_peek(t, 1U) == quote;
  if (multi) t->pos += 2U;
  while (t->pos < t->len) {
    uint8_t c = t->s[t->pos];
    if (!multi && c == '\n') return;
    if (multi && c == quote) {
      size_t run = femu_toml_quotes(t->s + t->pos, t->len - t->pos, quote);
      t->pos += run;
      if (run >= 3U) return;
    } else {
      t->pos++;
      if (c == quote) return;
      if (quote == '"' && c == '\\' && (toml_peek(t, 0U) == '"' || toml_peek(t, 0U) == '\\')) t->pos++;
    }
  }
}

/* Only values allow triple delimiters. Literal strings preserve backslashes. */
static bool toml_string(toml_t *t, femu_slice_t *out, bool value) {
  size_t start = t->pos;
  uint8_t quote = t->s[t->pos];
  bool multi = toml_peek(t, 1U) == quote && toml_peek(t, 2U) == quote;
  if (multi && !value)
    return toml_fail_at(t, start, "keys cannot be multi-line %s strings, expected basic string, literal string",
                        quote == '"' ? "basic" : "literal");
  toml_t token = *t;
  toml_scan_string(&token);
  size_t width = multi ? 3U : 1U;
  if (token.pos - start < 2U * width || memcmp(t->s + start, t->s + token.pos - width, width) != 0)
    return toml_fail_at(t, token.pos, "invalid %s%s string, expected `%c`", multi ? "multi-line " : "",
                        quote == '"' ? "basic" : "literal", quote);
  size_t end = token.pos - width;
  t->pos += width;
  if (multi) (void)toml_line_break(t);
  toml_buf_t b = {0};
  for (;;) {
    size_t line_start = t->pos;
    if (multi && toml_line_break(t)) {
      tb_put(&b, t->s + line_start, t->pos - line_start);
      continue;
    }
    if (t->pos >= t->len || t->s[t->pos] == '\n') {
      free(b.buf);
      return toml_fail_at(t, start, "unterminated string");
    }
    uint8_t ch = t->s[t->pos];
    if (ch == quote) {
      if (!multi) {
        t->pos++;
        break;
      }
      size_t run = femu_toml_quotes(t->s + t->pos, t->len - t->pos, quote);
      tb_put(&b, t->s + t->pos, femu_toml_quote_content(run));
      t->pos += run;
      if (run >= 3U) break;
      continue;
    }
    if ((ch < 0x20U && ch != '\t') || ch == 0x7FU) {
      free(b.buf);
      if (multi && ch == '\r')
        return toml_fail_at(t, t->pos + 1U, "carriage return must be followed by newline, expected newline");
      if (quote == '"')
        return toml_fail_at(t, t->pos, "%s", multi ? "invalid multi-line basic string, expected `\\`, characters"
                                                   : "invalid basic string, expected non-double-quote visible characters, `\\`");
      return toml_fail_at(t, t->pos, "%s", multi ? "invalid multi-line literal string, expected non-single-quote characters"
                                                 : "invalid literal string, expected non-single-quote visible characters");
    }
    if (ch == '\\' && quote == '"') {
      if (multi) {
        size_t slash = t->pos++;
        toml_skip_spaces(t);
        if (toml_line_break(t)) {
          do {
            toml_skip_spaces(t);
          } while (toml_line_break(t));
          continue;
        }
        if (t->pos > slash + 1U) {
          free(b.buf);
          return toml_fail_at(t, t->pos, "invalid multi-line basic string, expected newline");
        }
        t->pos = slash;
      }
      int e = t->pos + 1U < end ? toml_peek(t, 1U) : -1;
      static const char k_simple[] = "betnfr\"\\";
      static const char k_value[] = "\b\033\t\n\f\r\"\\";
      const char *hit = e > 0 ? strchr(k_simple, e) : NULL;
      if (hit != NULL) {
        char v = k_value[hit - k_simple];
        tb_put(&b, &v, 1U);
        t->pos += 2U;
        continue;
      }
      size_t digits = femu_toml_escape_digits((uint8_t)e);
      uint32_t cp = 0U;
      if (!digits) {
        free(b.buf);
        return toml_fail_at(t, t->pos + 1U, "missing escaped value, expected `b`, `e`, `f`, `n`, `r`, `\\`, `\"`, `x`, `u`, `U`");
      }
      for (size_t i = 0U; i < digits; i++) {
        size_t at = t->pos + 2U + i;
        int h = at < end ? hex_value(t->s[at]) : -1;
        if (h < 0) {
          free(b.buf);
          return toml_fail_at(t, at, "too few unicode value digits, expected unicode hexadecimal value");
        }
        cp = (cp << 4) | (uint32_t)h;
      }
      if (cp > 0x10FFFFU || (cp >= 0xD800U && cp <= 0xDFFFU)) {
        free(b.buf);
        return toml_fail_at(t, t->pos + 2U, "invalid value, expected unicode hexadecimal value");
      }
      put_utf8(&b, cp);
      t->pos += 2U + digits;
      continue;
    }
    tb_put(&b, &ch, 1U);
    t->pos++;
  }
  if (b.oom) {
    free(b.buf);
    return toml_fail_at(t, start, "out of memory");
  }
  uint8_t *dst = (uint8_t *)femu_arena_alloc(t->arena, b.len + 1U);
  if (dst == NULL) {
    free(b.buf);
    return toml_fail_at(t, start, "out of memory");
  }
  if (b.len > 0U) memcpy(dst, b.buf, b.len);
  free(b.buf);
  *out = femu_slice_from_bytes(dst, b.len);
  return true;
}

static bool is_bare_key_char(int ch) {
  return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '-';
}

#define TOML_MAX_KEY_PARTS 16U

/* A dotted key: up to `TOML_MAX_KEY_PARTS` bare or quoted parts, and where each part starts. */
typedef struct {
  femu_slice_t parts[TOML_MAX_KEY_PARTS];
  size_t at[TOML_MAX_KEY_PARTS];
  size_t count;
} toml_key_t;

static bool toml_atom_char(uint8_t ch);

static bool toml_key_parts(toml_t *t, femu_slice_t *parts, size_t *at, size_t *count) {
  *count = 0U;
  for (;;) {
    toml_skip_spaces(t);
    int ch = toml_peek(t, 0U);
    femu_slice_t part;
    size_t part_at = t->pos;
    if (ch == '"' || ch == '\'') {
      if (!toml_string(t, &part, false)) return false;
    } else {
      size_t s = t->pos;
      while (is_bare_key_char(toml_peek(t, 0U))) t->pos++;
      if (t->pos < t->len && toml_atom_char(t->s[t->pos]))
        return toml_fail_at(t, t->pos, "invalid unquoted key, expected letters, numbers, `-`, `_`");
      if (t->pos == s) return toml_fail_at(t, s, "unquoted keys cannot be empty, expected letters, numbers, `-`, `_`");
      part = femu_slice_from_bytes(t->s + s, t->pos - s);
    }
    if (*count == TOML_MAX_KEY_PARTS) return toml_fail_at(t, t->pos, "key has too many parts");
    if (at != NULL) at[*count] = part_at;
    parts[(*count)++] = part;
    toml_skip_spaces(t);
    if (toml_peek(t, 0U) != '.') return true;
    t->pos++;
  }
}

static bool toml_key(toml_t *t, toml_key_t *key) {
  return toml_key_parts(t, key->parts, key->at, &key->count);
}

static toml_node_t *node_new(toml_t *t, femu_slice_t key, toml_kind_t kind) {
  toml_node_t *n = (toml_node_t *)femu_arena_alloc(t->arena, sizeof(toml_node_t));
  if (n == NULL) return NULL;
  memset(n, 0, sizeof(*n));
  n->key = key;
  n->kind = kind;
  return n;
}

static toml_node_t *node_child(toml_node_t *table, femu_slice_t key) {
  for (toml_node_t *n = table->first; n != NULL; n = n->next) {
    if (femu_slice_eq(n->key, key)) return n;
  }
  return NULL;
}

static void node_append(toml_node_t *table, toml_node_t *child) {
  if (table->last == NULL) table->first = child;
  else table->last->next = child;
  table->last = child;
}


static bool toml_duplicate_key(toml_t *t, size_t at) {
  return toml_fail_at(t, at, "duplicate key");
}

static bool toml_cannot_extend(toml_t *t, const toml_node_t *value, size_t at) {
  return toml_fail_at(t, at, "cannot extend value of type %s with a dotted key", k_toml_value_kind_names[value->value_kind]);
}

/* The table `key->parts[0..count)` names below `root`, made as needed; `NULL` (after failing) when it cannot be
 * entered. As in the reference's `descend_path`: a table of arrays is entered at its last row; a dotted key
 * (`dotted`) cannot enter a table a header defined; crossing a value fails at that value's part. A dotted key also
 * cannot put its value in a table that dotted keys did not make (the reference's "mixed table types"): that fails at
 * the value's own part. */
static toml_node_t *toml_walk(toml_t *t, toml_node_t *root, const toml_key_t *key, size_t count, bool dotted, bool in_inline) {
  toml_node_t *cur = root;
  for (size_t i = 0U; i < count; i++) {
    toml_node_t *next = node_child(cur, key->parts[i]);
    if (next == NULL) {
      next = node_new(t, key->parts[i], TOML_TABLE);
      if (next == NULL) {
        (void)toml_fail_at(t, key->at[i], "out of memory");
        return NULL;
      }
      next->dotted = dotted;
      node_append(cur, next);
    } else if (next->kind == TOML_VALUE) {
      if (in_inline && next->value_kind == TOML_V_TABLE) (void)toml_duplicate_key(t, key->at[i]);
      else (void)toml_cannot_extend(t, next, key->at[i]);
      return NULL;
    } else if (next->kind == TOML_TABLE_ARRAY) {
      next = next->last;
    } else if (dotted && next->header_defined) {
      (void)toml_duplicate_key(t, key->at[i]);
      return NULL;
    }
    cur = next;
  }
  if (dotted && count > 0U && !cur->dotted) {
    (void)toml_duplicate_key(t, key->at[count]);
    return NULL;
  }
  return cur;
}

/* Store the value just read as the leaf `key->parts[count - 1]` of `table`. */
static bool toml_put_leaf(toml_t *t, toml_node_t *table, const toml_key_t *key, const toml_buf_t *value) {
  size_t last = key->count - 1U;
  if (node_child(table, key->parts[last]) != NULL) return toml_duplicate_key(t, key->at[last]);
  toml_node_t *leaf = node_new(t, key->parts[last], TOML_VALUE);
  uint8_t *copy = leaf != NULL ? (uint8_t *)femu_arena_alloc(t->arena, value->len + 1U) : NULL;
  if (copy == NULL || value->oom) return toml_fail_at(t, key->at[0], "out of memory");
  if (value->len > 0U) memcpy(copy, value->buf, value->len);
  leaf->value_json = femu_slice_from_bytes(copy, value->len);
  leaf->value_kind = t->value_kind;
  leaf->conversion_error = value->conversion_error;
  node_append(table, leaf);
  return true;
}

static bool toml_value(toml_t *t, toml_buf_t *out, uint32_t depth);
static bool toml_serialize(const toml_node_t *table, toml_buf_t *out);

/* An inline table is serialized at once (it cannot be extended later). */
static bool toml_inline_table(toml_t *t, toml_buf_t *out, uint32_t depth) {
  t->pos++;
  toml_node_t *root = node_new(t, femu_slice_from_bytes(NULL, 0U), TOML_TABLE);
  if (root == NULL) return toml_fail_at(t, t->pos, "out of memory");
  for (;;) {
    size_t after_separator = t->pos;
    if (!toml_skip_blank(t)) return false;
    if (toml_peek(t, 0U) == '}') {
      t->pos++;
      return toml_serialize(root, out);
    }
    if (toml_peek(t, 0U) == -1) return toml_fail_at(t, after_separator, "unclosed inline table, expected `}`");
    toml_key_t key;
    if (!toml_key(t, &key)) return false;
    if (!toml_skip_blank(t)) return false;
    if (toml_peek(t, 0U) != '=') return toml_fail_at(t, t->pos, "invalid literal string, expected `'`");
    t->pos++;
    if (!toml_skip_blank(t)) return false;
    if (toml_peek(t, 0U) == '}') return toml_fail_at(t, t->pos, "invalid literal string, expected `'`");
    toml_buf_t value = {0};
    if (!toml_value(t, &value, depth)) {
      free(value.buf);
      return false;
    }
    toml_node_t *table = toml_walk(t, root, &key, key.count - 1U, true, true);
    bool ok = table != NULL && toml_put_leaf(t, table, &key, &value);
    free(value.buf);
    if (!ok) return false;
    size_t after_value = t->pos;
    if (!toml_skip_blank(t)) return false;
    int ch = toml_peek(t, 0U);
    if (ch == -1) return toml_fail_at(t, after_value, "unclosed inline table, expected `}`");
    if (ch == ',') t->pos++;
    else if (ch != '}') return toml_fail_at(t, t->pos, "expected , or }");
  }
}

static bool toml_array(toml_t *t, toml_buf_t *out, uint32_t depth) {
  t->pos++;
  tb_puts(out, "[");
  bool first = true;
  for (;;) {
    if (!toml_skip_blank(t)) return false;
    if (t->pos >= t->len) return toml_fail_at(t, t->pos, "unterminated array");
    if (t->s[t->pos] == ']') {
      t->pos++;
      tb_puts(out, "]");
      return true;
    }
    if (!first) tb_puts(out, ",");
    first = false;
    if (!toml_value(t, out, depth)) return false;
    if (!toml_skip_blank(t)) return false;
    if (t->pos >= t->len) return toml_fail_at(t, t->pos, "unterminated array");
    if (t->s[t->pos] == ',') {
      t->pos++;
    } else if (t->s[t->pos] != ']') {
      return toml_fail_at(t, t->pos, "expected , or ]");
    }
  }
}

static bool toml_separator_error(toml_t *t, size_t at) {
  return toml_fail_at(t, at, "`_` may only go between digits, expected nothing");
}

/* Rust converts numeric tokens only after decoding the document. Keep conversion
 * errors on their values until table order is known. Array elements share a buffer,
 * so the first failing element wins. No partial JSON is returned on failure. */
static bool toml_defer_number(toml_t *t, toml_buf_t *out, size_t at, const char *fmt, ...) {
  if (!out->conversion_error) {
    toml_conversion_error_t *error = femu_arena_alloc(t->arena, sizeof(*error));
    if (!error) return toml_fail_at(t, at, "out of memory");
    error->at = at;
    va_list args;
    va_start(args, fmt);
    (void)vsnprintf(error->message, sizeof(error->message), fmt, args);
    va_end(args);
    out->conversion_error = error;
  }
  return true;
}

/* The reference distinguishes a rejected i128/u128 value from a token too wide even for the TOML parser. */
static bool toml_wide_integer(toml_t *t, toml_buf_t *out, size_t at, size_t first, uint32_t radix, bool negative) {
  const unsigned __int128 sign = (unsigned __int128)1U << 127U;
  const unsigned __int128 limit = negative ? sign : (unsigned __int128)-1;
  unsigned __int128 n = 0;
  for (size_t i = first; i < t->pos; ++i) {
    if (t->s[i] == '_') continue;
    uint32_t digit = femu_toml_digit(t->s[i]);
    if (n > (limit - digit) / radix) return toml_defer_number(t, out, at, "integer number overflowed");
    n = n * radix + digit;
  }
  const char *kind = !negative && n >= sign ? "u128" : "i128";
  char digits[40];
  size_t pos = sizeof(digits) - 1U;
  digits[pos] = '\0';
  do {
    digits[--pos] = (char)('0' + n % 10U);
    n /= 10U;
  } while (n != 0);
  return toml_defer_number(t, out, at, "invalid type: integer `%s%s` as %s, expected any valid TOML value",
                      negative ? "-" : "", digits + pos, kind);
}

static bool toml_integer(toml_t *t, toml_buf_t *out, size_t at, size_t first, uint32_t radix, bool negative) {
  t->value_kind = TOML_V_INTEGER;
  uint64_t n = 0;
  for (size_t i = first; i < t->pos; ++i) {
    if (t->s[i] == '_') continue;
    if (!femu_toml_append(n, radix, femu_toml_digit(t->s[i]), &n)) return toml_wide_integer(t, out, at, first, radix, negative);
  }
  if (negative && n > (uint64_t)INT64_MAX + 1U) return toml_wide_integer(t, out, at, first, radix, true);
  if (!negative && n > INT64_MAX) return toml_defer_number(t, out, at, "u64 value was too large");
  char num[24];
  (void)snprintf(num, sizeof(num), "%s%" PRIu64, negative && n > 0U ? "-" : "", n);
  tb_puts(out, num);
  return true;
}

/* Validate all float groups before checking separators, as in ensure_float. */
static bool toml_float_digits(toml_t *t, size_t *cursor, const char *part, bool mantissa) {
  size_t first = *cursor, digits = 0U;
  while (*cursor < t->pos) {
    uint8_t c = t->s[*cursor];
    if (femu_toml_digit(c) < 10U) digits++;
    else if (c != '_') break;
    (*cursor)++;
  }
  if (digits == 0U) return toml_fail_at(t, first, "invalid %s, expected digits", part);
  if (mantissa && digits > 1U && t->s[first] == '0')
    return toml_fail_at(t, first, "unexpected leading zero, expected nothing");
  return true;
}

static bool toml_float(toml_t *t, toml_buf_t *out, size_t at, size_t i) {
  if (!toml_float_digits(t, &i, "mantissa", true)) return false;
  if (i < t->pos && t->s[i] == '.') {
    ++i;
    if (!toml_float_digits(t, &i, "fraction", false)) return false;
  }
  if (i < t->pos && (t->s[i] == 'e' || t->s[i] == 'E')) {
    ++i;
    if (i < t->pos && (t->s[i] == '+' || t->s[i] == '-')) ++i;
    if (!toml_float_digits(t, &i, "exponent", false)) return false;
  }
  if (i != t->pos) return toml_fail_at(t, i, "invalid float, expected nothing");
  for (size_t k = at; k < t->pos; k++) {
    if (t->s[k] == '_' && (k == at || k + 1U == t->pos || femu_toml_digit(t->s[k - 1U]) >= 10U ||
                           femu_toml_digit(t->s[k + 1U]) >= 10U)) return toml_separator_error(t, k);
  }
  size_t offset = out->len;
  for (size_t k = at + (t->s[at] == '+'); k < t->pos; ++k) {
    if (t->s[k] != '_') tb_put(out, t->s + k, 1U);
  }
  if (out->oom) return toml_fail_at(t, at, "out of memory");
  femu_slice_t token = femu_slice_from_bytes((const uint8_t *)out->buf + offset, out->len - offset);
  femu_json_val_t value;
  femu_json_err_t status = femu_json_parse_preserve_number_kinds(token, t->arena, &value);
  t->value_kind = TOML_V_FLOAT;
  if (status == FEMU_JSON_ERR_NUMBER_RANGE) return toml_defer_number(t, out, at, "floating-point number overflowed");
  if (status != FEMU_JSON_OK) return toml_fail_at(t, at, "out of memory");
  return true;
}

static bool toml_invalid_scalar(toml_t *t, size_t at, size_t end);

static bool toml_number(toml_t *t, toml_buf_t *out, size_t at) {
  const uint8_t *s = t->s;
  size_t end = t->pos;
  if (at == end) return toml_fail_at(t, at, "string values must be quoted, expected literal string");
  bool negative = s[at] == '-';
  size_t first = at + (negative || s[at] == '+');
  if (first == end) return toml_fail_at(t, at, "string values must be quoted, expected literal string");
  if (s[first] == '+' || s[first] == '-') return toml_fail_at(t, first, "redundant numeric sign, expected nothing");
  if (end - first == 3U && (memcmp(s + first, "nan", 3U) == 0 || memcmp(s + first, "inf", 3U) == 0)) {
    t->nonfinite = true;
    t->value_kind = TOML_V_FLOAT;
    tb_puts(out, t->only_datetimes ? "0" : "null");
    return true;
  }
  if (s[first] == 'i' || s[first] == 'I') return toml_fail_at(t, first, "invalid float, expected `inf`");
  if (s[first] == 'n' || s[first] == 'N') return toml_fail_at(t, first, "invalid float, expected `nan`");
  if (s[first] == '.') return toml_fail_at(t, at, "invalid mantissa, expected digits");
  uint32_t radix = 10U;
  if (s[first] == '0' && end - first >= 2U) {
    uint8_t next = s[first + 1U];
    switch (next) {
      case 'X': case 'x': radix = 16U; break;
      case 'O': case 'o': radix = 8U; break;
      case 'B': case 'b': radix = 2U; break;
      default: break;
    }
    if (radix != 10U) {
      if (first != at) return toml_fail_at(t, at, "integers with a radix cannot be signed, expected nothing");
      if (next < 'a') return toml_fail_at(t, at, "radix must be lowercase, expected `0%c`", next + ('a' - 'A'));
      first += 2U;
    }
  }
  if (radix == 10U) {
    size_t rest = first;
    while (rest < end && femu_toml_digit(s[rest]) < 10U) rest++;
    if (rest == first && s[first] != '_') return toml_invalid_scalar(t, at, end);
    if (memchr(s + rest, '.', end - rest) || memchr(s + rest, 'e', end - rest) || memchr(s + rest, 'E', end - rest))
      return toml_float(t, out, at, first);
    if (rest < end && s[rest] != '_') return toml_invalid_scalar(t, at, end);
    if (s[first] == '0' && end - first > 1U) return toml_fail_at(t, first, "unexpected leading zero, expected nothing");
  }
  size_t i = femu_toml_digits_end(s, end, first, radix);
  if (i == end && first != end) return toml_integer(t, out, at, first, radix, negative);
  if (radix != 10U && i < end) {
    if (i == first && (s[i] == '+' || s[i] == '-')) return toml_fail_at(t, i, "unexpected sign, expected nothing");
    for (size_t k = i; k < end; ++k) {
      if (s[k] != '_' && femu_toml_digit(s[k]) >= radix)
        return toml_fail_at(t, k, "invalid %s number", radix == 2U ? "binary" : radix == 8U ? "octal" : "hexadecimal");
    }
  }
  for (size_t k = i; k < end; ++k) {
    if (s[k] == '_' && (k == first || k + 1U == end || femu_toml_digit(s[k - 1U]) >= 16U ||
                         femu_toml_digit(s[k + 1U]) >= 16U)) return toml_separator_error(t, k);
  }
  t->value_kind = TOML_V_INTEGER;
  return toml_defer_number(t, out, at, "integer number overflowed");
}

/* The reference (toml_parser 1.1.5) reads an unquoted value as one scalar: atoms (runs that stop at
 * `.=,[]{} \t#\r\n`), `.` tokens, and blanks followed by another atom. */
static bool toml_atom_char(uint8_t ch) {
  return ch != '.' && ch != '=' && ch != ',' && ch != '[' && ch != ']' && ch != '{' && ch != '}' && ch != ' ' &&
         ch != '\t' && ch != '#' && ch != '\r' && ch != '\n';
}

static bool toml_atom_start(uint8_t ch) { return toml_atom_char(ch) && ch != '"' && ch != '\''; }

/* The end of the scalar starting at `at`. */
static size_t toml_scalar_end(const toml_t *t, size_t at) {
  size_t i = at;
  while (i < t->len) {
    uint8_t ch = t->s[i];
    if (ch == '.') {
      i++;
    } else if (toml_atom_start(ch)) {
      while (i < t->len && toml_atom_char(t->s[i])) i++;
    } else if (ch == ' ' || ch == '\t') {
      size_t j = i;
      while (j < t->len && (t->s[j] == ' ' || t->s[j] == '\t')) j++;
      if (j == t->len || !toml_atom_start(t->s[j])) break;
      i = j;
    } else {
      break;
    }
  }
  return i;
}

/* Empty key components are decoder errors. Return the end of the last component
 * before trailing whitespace, or zero if a component is missing. */
static size_t toml_scan_key(toml_t *t) {
  for (;;) {
    toml_skip_spaces(t);
    size_t start = t->pos;
    int ch = toml_peek(t, 0U);
    if (ch == '"' || ch == '\'') toml_scan_string(t);
    else while (t->pos < t->len && toml_atom_char(t->s[t->pos])) t->pos++;
    size_t end = t->pos;
    toml_skip_spaces(t);
    if (toml_peek(t, 0U) != '.') return end == start ? 0U : end;
    t->pos++;
  }
}

static bool toml_scan_value(toml_t *t, unsigned depth);

static bool toml_scan_container(toml_t *t, unsigned depth) {
  bool table = t->s[t->pos++] == '{';
  int close = table ? '}' : ']';
  enum { KEY, ASSIGN, VALUE, COMMA } state = table ? KEY : VALUE;
  static const char *const expected[] = {"key", "`=`", "value", "`,`"};
  for (;;) {
    size_t last = t->pos;
    while (last && (t->s[last - 1U] == ' ' || t->s[last - 1U] == '\t')) last--;
    if (!toml_skip_blank(t)) return false;
    int ch = toml_peek(t, 0U);
    if (ch < 0)
      return toml_fail_at(t, last, "unclosed %s, expected `%c`", table ? "inline table" : "array", close);
    if (ch == close) {
      t->pos++;
      return true;
    }
    if (ch == ',') {
      if (state != COMMA)
        return toml_fail_at(t, t->pos, "extra comma in %s, expected %s", table ? "inline table" : "array", expected[state]);
      state = table ? KEY : VALUE;
      t->pos++;
    } else if (ch == '=') {
      if (!table) return toml_fail_at(t, t->pos, "unexpected `=` in array, expected value, `]`");
      if (state != KEY && state != ASSIGN)
        return toml_fail_at(t, t->pos, "extra assignment between key-value pairs, expected %s", expected[state]);
      t->pos++;
      state = VALUE;
    } else if (ch == '}' || ch == ']') {
      if (!table && state == COMMA)
        return toml_fail_at(t, t->pos, "missing comma between array elements, expected `,`");
      if (table && state != VALUE)
        return toml_fail_at(t, t->pos, "invalid inline table element, expected %s", expected[state]);
      return toml_fail_at(t, t->pos, "missing %s opening, expected `%c`", table ? "array" : "inline table", table ? '[' : '{');
    } else if (state == VALUE) {
      if (!toml_scan_value(t, depth)) return false;
      state = COMMA;
    } else if (state == ASSIGN) {
      return toml_fail_at(t, t->pos, "missing assignment between key-value pairs, expected `=`");
    } else if (table && (ch == '[' || ch == '{')) {
      return toml_fail_at(t, t->pos, "missing key for inline table element, expected %s", expected[state]);
    } else if (state == KEY) {
      (void)toml_scan_key(t);
      state = ASSIGN;
    } else {
      return toml_fail_at(t, t->pos, "missing comma between %s, expected `,`", table ? "key-value pairs" : "array elements");
    }
  }
}

static bool toml_scan_value(toml_t *t, unsigned depth) {
  int ch = toml_peek(t, 0U);
  if (ch == '[' || ch == '{') {
    if (depth >= TOML_MAX_DEPTH) return toml_fail_at(t, t->pos, "nested too deeply");
    return toml_scan_container(t, depth + 1U);
  }
  if (ch == '=') return toml_fail_at(t, t->pos, "extra `=`, expected nothing");
  if (ch == ']') return toml_fail_at(t, t->pos, "missing array opening, expected `[`");
  if (ch == '}') return toml_fail_at(t, t->pos, "missing inline table opening, expected `{`");
  if (ch == '"' || ch == '\'') toml_scan_string(t);
  else t->pos = toml_scalar_end(t, t->pos);
  return true;
}

static bool toml_scan_document(toml_t *t) {
  t->pos = 0U;
  t->failed = false;
  while (toml_skip_blank(t) && t->pos < t->len) {
    int ch = toml_peek(t, 0U);
    if (ch == ']') return toml_fail_at(t, t->pos, "missing table open, expected `[`");
    if (ch == ',' || ch == '{' || ch == '}') return toml_fail_at(t, t->pos, "invalid key-value pair, expected key");
    if (ch == '[') {
      t->pos++;
      bool array = toml_peek(t, 0U) == '[';
      if (array) t->pos++;
      size_t end = toml_scan_key(t);
      if (toml_peek(t, 0U) != ']') {
        if (end != 0U)
          return toml_fail_at(t, end, "unclosed %s, expected `%s`", array ? "array table" : "table", array ? "]]" : "]");
        while (t->pos < t->len && t->s[t->pos] != '\n' && t->s[t->pos] != '\r') t->pos++;
        continue;
      }
      t->pos++;
      if (array) {
        if (toml_peek(t, 0U) != ']') return toml_fail_at(t, t->pos, "unclosed array table, expected `]`");
        t->pos++;
      }
    } else {
      (void)toml_scan_key(t);
      if (toml_peek(t, 0U) != '=')
        return toml_fail_at(t, t->pos, "%s, expected `=`", ch == '.' ? "missing value for key" : "key with no value");
      t->pos++;
      toml_skip_spaces(t);
      if (!toml_scan_value(t, 0U)) return false;
    }
    if (!toml_end_of_line(t)) return false;
  }
  return !t->failed;
}

/* Whether the reference decodes `s[at..end)` as a datetime: optional signs (only without a blank), then digits
 * followed by `-` or `:` (decode_unquoted_scalar and decode_datetime_or_float_or_integer). */
static bool toml_scalar_is_datetime(const uint8_t *s, size_t at, size_t end) {
  size_t i = at;
  if (s[i] == '+' || s[i] == '-') {
    if (memchr(s + at, ' ', end - at) != NULL) return false;
    i++;
  }
  size_t digits = i;
  while (digits < end && s[digits] >= '0' && s[digits] <= '9') digits++;
  return digits > i && digits < end && (s[digits] == '-' || s[digits] == ':');
}

/* decode_invalid: an unquoted scalar that is no value, told by how it ends. */
static bool toml_invalid_scalar(toml_t *t, size_t at, size_t end) {
  static const char *const kQuotes[] = {"\'\'\'", "\"\"\"", "\'", "\""};
  for (size_t q = 0U; q < sizeof(kQuotes) / sizeof(kQuotes[0]); q++) {
    size_t n = strlen(kQuotes[q]);
    if (end - at >= n && memcmp(t->s + end - n, kQuotes[q], n) == 0) {
      return toml_fail_at(t, at, "missing opening quote, expected `%s`", kQuotes[q]);
    }
  }
  return toml_fail_at(t, at, "string values must be quoted, expected literal string");
}

/* The tokens of toml_datetime's Lexer: a digit run, one of `-:.Tt Zz+`, or the unknown rest. */
typedef enum { DT_DIGITS, DT_DASH, DT_COLON, DT_DOT, DT_T, DT_SPACE, DT_Z, DT_PLUS, DT_UNKNOWN } toml_dt_kind_t;

typedef struct {
  const uint8_t *s;
  size_t pos;
  size_t end;
} toml_dt_lexer_t;

typedef struct {
  toml_dt_kind_t kind;
  size_t at;
  size_t len;
} toml_dt_token_t;

static bool dt_next(toml_dt_lexer_t *lx, toml_dt_token_t *tk) {
  if (lx->pos >= lx->end) return false;
  uint8_t ch = lx->s[lx->pos];
  size_t len = 1U;
  tk->at = lx->pos;
  switch (ch) {
    case '-': tk->kind = DT_DASH; break;
    case ':': tk->kind = DT_COLON; break;
    case '.': tk->kind = DT_DOT; break;
    case 'T': case 't': tk->kind = DT_T; break;
    case ' ': tk->kind = DT_SPACE; break;
    case 'Z': case 'z': tk->kind = DT_Z; break;
    case '+': tk->kind = DT_PLUS; break;
    default:
      if (ch >= '0' && ch <= '9') {
        tk->kind = DT_DIGITS;
        while (lx->pos + len < lx->end && lx->s[lx->pos + len] >= '0' && lx->s[lx->pos + len] <= '9') len++;
      } else {
        tk->kind = DT_UNKNOWN;
        len = lx->end - lx->pos;
      }
      break;
  }
  tk->len = len;
  lx->pos += len;
  return true;
}

/* The next token, when it is of `kind`. */
static bool dt_take(toml_dt_lexer_t *lx, toml_dt_kind_t kind, toml_dt_token_t *tk) {
  return dt_next(lx, tk) && tk->kind == kind;
}

/* Whether the next token is of `kind`, without taking it. */
static bool dt_peek_is(const toml_dt_lexer_t *lx, toml_dt_kind_t kind) {
  toml_dt_lexer_t peek = *lx;
  toml_dt_token_t tk;
  return dt_next(&peek, &tk) && tk.kind == kind;
}

/* A two- or four-digit token's value (the length is checked first). */
static uint32_t dt_value(const uint8_t *s, const toml_dt_token_t *tk) {
  uint32_t v = 0U;
  for (size_t k = 0U; k < tk->len; k++) v = v * 10U + (uint32_t)(s[tk->at + k] - '0');
  return v;
}

/* DatetimeParseError's text: `invalid <what>` (or `invalid datetime`), then `, expected <expected>` if any. */
static bool dt_fail(toml_t *t, size_t at, const char *what, const char *expected) {
  if (expected == NULL) return toml_fail_at(t, at, "invalid %s", what != NULL ? what : "datetime");
  return toml_fail_at(t, at, "invalid %s, expected %s", what != NULL ? what : "datetime", expected);
}

/* `HH:MM[:SS[.fraction]]` after a date or alone (Datetime::from_str's partial-time). */
static bool dt_time(toml_t *t, size_t at, toml_dt_lexer_t *lx) {
  toml_dt_token_t hour, minute, second, tk;
  bool has_second = false;
  if (!dt_take(lx, DT_DIGITS, &hour)) return dt_fail(t, at, "time", "hour");
  if (!dt_take(lx, DT_COLON, &tk)) return dt_fail(t, at, "time", "`:` (HH:MM)");
  if (!dt_take(lx, DT_DIGITS, &minute)) return dt_fail(t, at, "time", "minute");
  if (dt_peek_is(lx, DT_COLON)) {
    (void)dt_next(lx, &tk);
    if (!dt_take(lx, DT_DIGITS, &second)) return dt_fail(t, at, "time", "second");
    has_second = true;
    if (dt_peek_is(lx, DT_DOT)) {
      (void)dt_next(lx, &tk);
      if (!dt_take(lx, DT_DIGITS, &tk)) return dt_fail(t, at, "time", "nanosecond");
    }
  }
  if (hour.len != 2U) return dt_fail(t, at, "time", "a two-digit hour (HH)");
  if (minute.len != 2U) return dt_fail(t, at, "time", "a two-digit minute (MM)");
  if (has_second && second.len != 2U) return dt_fail(t, at, "time", "a two-digit second (SS)");
  if (dt_value(t->s, &hour) > 23U) return dt_fail(t, at, "time", "hour between 00 and 23");
  if (dt_value(t->s, &minute) > 59U) return dt_fail(t, at, "time", "minute between 00 and 59");
  if (has_second && dt_value(t->s, &second) > 60U) return dt_fail(t, at, "time", "second between 00 and 60");
  return true;
}

/* `Z` or `(+|-)HH:MM` after a date and time, if any. */
static bool dt_offset(toml_t *t, size_t at, toml_dt_lexer_t *lx) {
  toml_dt_token_t tk, hours, minutes;
  if (!dt_next(lx, &tk) || tk.kind == DT_Z) return true;
  if (tk.kind != DT_PLUS && tk.kind != DT_DASH) return dt_fail(t, at, "offset", "`Z`, +OFFSET, -OFFSET");
  if (!dt_take(lx, DT_DIGITS, &hours)) return dt_fail(t, at, "offset", "hour");
  if (!dt_take(lx, DT_COLON, &tk)) return dt_fail(t, at, "offset", "`:` (HH:MM)");
  if (!dt_take(lx, DT_DIGITS, &minutes)) return dt_fail(t, at, "offset", "minute");
  if (hours.len != 2U) return dt_fail(t, at, "offset", "a two-digit hour (HH)");
  if (minutes.len != 2U) return dt_fail(t, at, "offset", "a two-digit minute (MM)");
  if (dt_value(t->s, &hours) > 23U) return dt_fail(t, at, "offset", "hours between 00 and 23");
  if (dt_value(t->s, &minutes) > 59U) return dt_fail(t, at, "offset", "minutes between 00 and 59");
  return true;
}

/* An offset datetime, local datetime, local date or local time in `s[at..end)`, checked as toml_datetime 0.7.5's
 * Datetime::from_str does, with its error text. The reference refuses every datetime in configuration files once
 * the document has parsed, so this only validates it. */
static bool toml_datetime(toml_t *t, size_t at, size_t end) {
  toml_dt_lexer_t lx = {t->s, at, end};
  toml_dt_token_t year, month, day, tk;
  bool has_date = false;
  if (!dt_take(&lx, DT_DIGITS, &year)) return dt_fail(t, at, NULL, "year or hour");
  if (!dt_next(&lx, &tk) || (tk.kind != DT_DASH && tk.kind != DT_COLON)) {
    return dt_fail(t, at, NULL, "`-` (YYYY-MM) or `:` (HH:MM)");
  }
  if (tk.kind == DT_DASH) {
    if (!dt_take(&lx, DT_DIGITS, &month)) return dt_fail(t, at, "date", "month");
    if (!dt_take(&lx, DT_DASH, &tk)) return dt_fail(t, at, "date", "`-` (MM-DD)");
    if (!dt_take(&lx, DT_DIGITS, &day)) return dt_fail(t, at, "date", "day");
    if (year.len != 4U) return dt_fail(t, at, "date", "a four-digit year (YYYY)");
    if (month.len != 2U) return dt_fail(t, at, "date", "a two-digit month (MM)");
    if (day.len != 2U) return dt_fail(t, at, "date", "a two-digit day (DD)");
    uint32_t m = dt_value(t->s, &month), d = dt_value(t->s, &day);
    if (m < 1U || m > 12U) return dt_fail(t, at, "date", "month between 01 and 12");
    uint32_t last = femu_toml_month_days(dt_value(t->s, &year), m);
    if (d < 1U || d > last) {
      char expected[24];
      (void)snprintf(expected, sizeof(expected), "day between 01 and %02u", last);
      return dt_fail(t, at, "date", expected);
    }
    has_date = true;
  } else {
    lx.pos = at; /* a local time: read again from the start */
  }
  bool has_time = !has_date;
  if (has_date && dt_next(&lx, &tk)) {
    if (tk.kind != DT_T && tk.kind != DT_SPACE) return dt_fail(t, at, "date-time", "`T` between date and time");
    has_time = true;
  }
  if (has_time && !dt_time(t, at, &lx)) return false;
  if (has_date && has_time && !dt_offset(t, at, &lx)) return false;
  if (lx.pos < end) return dt_fail(t, at, NULL, NULL);
  t->pos = end;
  return true;
}

static bool toml_value(toml_t *t, toml_buf_t *out, uint32_t depth) {
  size_t start = t->pos;
  int ch = toml_peek(t, 0U);
  if (ch == '"' || ch == '\'') {
    femu_slice_t s;
    if (!toml_string(t, &s, true)) return false;
    tb_put_json_string(out, s);
    t->value_kind = TOML_V_STRING;
    return true;
  }
  if (ch == '[' || ch == '{') {
    if (depth + 1U > TOML_MAX_DEPTH) return toml_fail_at(t, start, "nested too deeply");
    bool ok = ch == '[' ? toml_array(t, out, depth + 1U) : toml_inline_table(t, out, depth + 1U);
    t->value_kind = ch == '[' ? TOML_V_ARRAY : TOML_V_TABLE;
    return ok;
  }
  size_t scalar_end = toml_scalar_end(t, start);
  if (scalar_end > start && toml_scalar_is_datetime(t->s, start, scalar_end)) {
    if (!toml_datetime(t, start, scalar_end)) return false;
    /* TOML has no null. A temporary marker lets us report the full key after parsing all tables. */
    t->datetime = true;
    t->value_kind = TOML_V_DATETIME;
    tb_puts(out, "null");
    return true;
  }
  if (scalar_end > start && memchr(t->s + start, ' ', scalar_end - start) != NULL)
    return toml_invalid_scalar(t, start, scalar_end);
  t->pos = scalar_end;
  femu_slice_t tok = femu_slice_from_bytes(t->s + start, t->pos - start);
  if (femu_slice_eq(tok, femu_slice_from_cstr("true")) || femu_slice_eq(tok, femu_slice_from_cstr("false"))) {
    tb_put(out, tok.ptr, tok.len);
    t->value_kind = TOML_V_BOOLEAN;
    return true;
  }
  if (ch == 't' || ch == 'T' || ch == 'f' || ch == 'F')
    return toml_fail_at(t, start, "invalid boolean, expected `%s`", ch == 't' || ch == 'T' ? "true" : "false");
  return toml_number(t, out, start);
}

static bool toml_serialize(const toml_node_t *table, toml_buf_t *out) {
  bool array = table->kind == TOML_TABLE_ARRAY;
  /* Select by UTF-8 key order without reordering the JSON. Equal (array row)
   * keys keep the first failure. */
  const toml_node_t *failed = NULL;
  toml_conversion_error_t *prior = out->conversion_error, *selected = NULL;
  tb_puts(out, array ? "[" : "{");
  for (const toml_node_t *n = table->first; n != NULL; n = n->next) {
    if (n != table->first) tb_puts(out, ",");
    if (!array) {
      tb_put_json_string(out, n->key);
      tb_puts(out, ":");
    }
    out->conversion_error = n->conversion_error;
    if (n->kind == TOML_VALUE) {
      tb_put(out, n->value_json.ptr, n->value_json.len);
    } else {
      (void)toml_serialize(n, out);
    }
    if (out->conversion_error && (!failed || (!array && femu_slice_cmp(n->key, failed->key) < 0))) {
      failed = n;
      selected = out->conversion_error;
    }
  }
  out->conversion_error = prior ? prior : selected;
  tb_puts(out, array ? "]" : "}");
  return true;
}

/* The reference attaches an array-table row at the next header or EOF.
 * Errors inside the row therefore precede conflicts on its destination path. */
static bool toml_append_table(toml_t *t, toml_node_t *root, const toml_key_t *key, toml_node_t *row) {
  toml_node_t *parent = toml_walk(t, root, key, key->count - 1U, false, false);
  if (parent == NULL) return false;
  size_t last = key->count - 1U;
  toml_node_t *array = node_child(parent, key->parts[last]);
  if (array != NULL && array->kind != TOML_TABLE_ARRAY) return toml_duplicate_key(t, key->at[last]);
  if (array == NULL) {
    array = node_new(t, key->parts[last], TOML_TABLE_ARRAY);
    if (array == NULL) return toml_fail_at(t, key->at[0], "out of memory");
    node_append(parent, array);
  }
  node_append(array, row);
  return true;
}

/* `[key]`: a table not yet defined by a header or by dotted keys (an implicit parent may be defined once). */
static bool toml_define_table(toml_t *t, toml_node_t *root, const toml_key_t *key, toml_node_t **current) {
  toml_node_t *parent = toml_walk(t, root, key, key->count - 1U, false, false);
  if (parent == NULL) return false;
  size_t last = key->count - 1U;
  toml_node_t *table = node_child(parent, key->parts[last]);
  if (table == NULL) {
    table = node_new(t, key->parts[last], TOML_TABLE);
    if (table == NULL) return toml_fail_at(t, key->at[0], "out of memory");
    node_append(parent, table);
  } else if (table->kind != TOML_TABLE || table->header_defined || table->dotted) {
    return toml_duplicate_key(t, key->at[last]);
  }
  table->header_defined = true;
  *current = table;
  return true;
}

static bool toml_header(toml_t *t, toml_node_t *root, toml_node_t **current, toml_key_t *pending) {
  if (pending->count && !toml_append_table(t, root, pending, *current)) return false;
  bool array = toml_peek(t, 1U) == '[';
  t->pos += array ? 2U : 1U;
  if (!toml_key(t, pending)) return false;
  if (array) {
    if (toml_peek(t, 0U) != ']' || toml_peek(t, 1U) != ']') return toml_fail_at(t, t->pos, "expected ]]");
    t->pos += 2U;
    if (!toml_end_of_line(t)) return false;
    *current = node_new(t, femu_slice_from_bytes(NULL, 0U), TOML_TABLE);
    if (*current == NULL) return toml_fail_at(t, pending->at[0], "out of memory");
    (*current)->header_defined = true;
    return true;
  }
  if (toml_peek(t, 0U) != ']') return toml_fail_at(t, t->pos, "expected ]");
  t->pos++;
  if (!toml_define_table(t, root, pending, current)) return false;
  pending->count = 0U;
  return toml_end_of_line(t);
}

static bool toml_key_value(toml_t *t, toml_node_t *current) {
  toml_key_t key;
  if (!toml_key(t, &key)) return false;
  if (toml_peek(t, 0U) != '=') return toml_fail_at(t, t->pos, "expected =");
  t->pos++;
  toml_skip_spaces(t);
  /* The decoder finishes the right-hand side before inserting the key. */
  toml_buf_t value = {0};
  bool ok = toml_value(t, &value, 0U);
  if (ok) {
    toml_node_t *table = toml_walk(t, current, &key, key.count - 1U, true, false);
    ok = table != NULL && toml_put_leaf(t, table, &key, &value);
  }
  free(value.buf);
  return ok && toml_end_of_line(t);
}

/* Match the reference's stack traversal of sorted tables and arrays. */
static bool toml_nonfinite_path(const femu_json_val_t *value, toml_buf_t *path) {
  if (value->kind == FEMU_JSON_NULL) return true;
  size_t length = path->len;
  if (value->kind == FEMU_JSON_OBJECT) {
    for (size_t i = value->u.object_val.count; i > 0U; --i) {
      const femu_json_member_t *entry = &value->u.object_val.members[i - 1U];
      if (length != 0U) tb_puts(path, ".");
      bool bare = entry->key.len != 0U;
      for (size_t k = 0; k < entry->key.len && bare; ++k) bare = is_bare_key_char(entry->key.ptr[k]);
      if (bare) tb_put(path, entry->key.ptr, entry->key.len);
      else tb_put_json_string(path, entry->key);
      if (toml_nonfinite_path(entry->value, path)) return true;
      path->len = length;
    }
  } else if (value->kind == FEMU_JSON_ARRAY) {
    for (size_t i = value->u.array_val.count; i > 0U; --i) {
      char index[24];
      (void)snprintf(index, sizeof(index), "[%zu]", i - 1U);
      tb_puts(path, index);
      if (toml_nonfinite_path(&value->u.array_val.items[i - 1U], path)) return true;
      path->len = length;
    }
  }
  return false;
}

/* Parse `text` into `*json` (no special-value check). With `only_datetimes`, non-finite floats read as 0 so that only
 * datetimes leave a marker. */
static bool toml_convert(toml_t *t, femu_slice_t *json) {
  toml_node_t *root = node_new(t, femu_slice_from_bytes(NULL, 0U), TOML_TABLE);
  if (root == NULL) return toml_fail_at(t, 0U, "out of memory");
  toml_node_t *current = root;
  toml_key_t pending = {0};
  while (t->pos < t->len) {
    toml_skip_spaces(t);
    int ch = toml_peek(t, 0U);
    bool ok;
    if (ch == '#' || ch == '\n' || ch == '\r' || ch < 0) {
      ok = toml_end_of_line(t);
    } else if (ch == '[') {
      ok = toml_header(t, root, &current, &pending);
    } else {
      ok = toml_key_value(t, current);
    }
    if (!ok) return false;
  }
  if (pending.count && !toml_append_table(t, root, &pending, current)) return false;
  toml_buf_t out = {0};
  (void)toml_serialize(root, &out);
  if (out.conversion_error) {
    free(out.buf);
    return toml_fail_at(t, out.conversion_error->at, "%s", out.conversion_error->message);
  }
  uint8_t *dst = out.oom ? NULL : (uint8_t *)femu_arena_alloc(t->arena, out.len + 1U);
  if (dst == NULL) {
    free(out.buf);
    return toml_fail_at(t, t->pos, "out of memory");
  }
  memcpy(dst, out.buf, out.len);
  dst[out.len] = '\0';
  free(out.buf);
  *json = femu_slice_from_bytes(dst, out.len);
  return true;
}

/* The path of the special value the reference reports first, into `path`; false when out of memory. */
static bool toml_special_path(toml_t *t, femu_slice_t json, femu_json_val_t *root, toml_buf_t *path) {
  if (femu_json_parse(json, t->arena, root) != FEMU_JSON_OK) return false;
  return toml_nonfinite_path(root, path) && !path->oom;
}

/* A document with datetimes or non-finite floats parsed. Like the reference, it is refused for a missing
 * schemaVersion first, then for the special value its stack traversal reaches first. To tell a datetime from a
 * non-finite float when both occur, the text is parsed again with only datetimes marked: the first marked path is the
 * same exactly when the reported value is a datetime. */
static bool toml_special_error(toml_t *t, femu_slice_t text, femu_slice_t json) {
  femu_json_val_t root;
  toml_buf_t path = {0};
  bool found = toml_special_path(t, json, &root, &path);
  bool is_datetime = t->datetime && !t->nonfinite;
  if (found && t->datetime && t->nonfinite) {
    toml_t again = {text.ptr, text.len, 0U, t->label, NULL, 0U, t->arena, false, false, false, true, 0U};
    femu_slice_t marked;
    femu_json_val_t marked_root;
    toml_buf_t marked_path = {0};
    if (!toml_convert(&again, &marked) || !toml_special_path(&again, marked, &marked_root, &marked_path)) {
      found = false;
    } else {
      is_datetime = marked_path.len == path.len && memcmp(marked_path.buf, path.buf, path.len) == 0;
    }
    free(marked_path.buf);
  }
  if (t->err != NULL && t->err_cap != 0U) {
    if (!found) (void)snprintf(t->err, t->err_cap, "out of memory");
    else if (member(&root, "schemaVersion") == NULL) {
      (void)snprintf(t->err, t->err_cap, "a TOML configuration must set schemaVersion = 1 (firebase.json is JSON only)");
    } else if (is_datetime) {
      (void)snprintf(t->err, t->err_cap, "%s: TOML datetime values are not supported; use a quoted string", path.buf);
    } else {
      (void)snprintf(t->err, t->err_cap, "%s: non-finite TOML numbers are not supported", path.buf);
    }
  }
  free(path.buf);
  return false;
}

bool femu_config_toml_to_json(femu_slice_t text,
                              const char *label,
                              femu_arena_t *arena,
                              femu_slice_t *out_json,
                              char *err,
                              size_t err_cap) {
  /* Keys and strings are copied byte for byte into the JSON, so only UTF-8 text can make valid JSON. */
  if (text.len > 0U && !femu_utf8_validate(text.ptr, text.len)) {
    if (err != NULL && err_cap > 0U) (void)snprintf(err, err_cap, "config is not UTF-8");
    return false;
  }
  toml_t t = {text.ptr, text.len, 0U, label, err, err_cap, arena, false, false, false, false, 0U};
  femu_slice_t json;
  if (!toml_convert(&t, &json)) {
    if (err != NULL && err_cap != 0U) (void)toml_scan_document(&t);
    return false;
  }
  if (t.nonfinite || t.datetime) return toml_special_error(&t, text, json);
  *out_json = json;
  return true;
}

#endif /* !C2PULSE */
