#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "femu_arena.h"
#include "femu_diagnostic.h"
#include "femu_auth_signin_config.h"
#include "femu_auth_password_policy.h"
#include "femu_auth_totp.h"
#include "femu_firestore_location.h"
#include "femu_firestore_admin.h"
#include "femu_auth_quota.h"
#include "femu_auth_blocking.h"
#include "femu_auth_overrides.h"
#include "femu_config.h"
#include "femu_functions.h"
#include "femu_config_scan.h"
#include "femu_format.h"
#include "femu_text_fit.h"
#include "femu_config_decide.h"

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

static inline bool femu_config_identifier_byte(uint8_t ch)
  _ensures(return == (ch == 45 || (48 <= ch && ch <= 57) || (65 <= ch && ch <= 90) || (97 <= ch && ch <= 122)))
{
  return ch == 45U || (48U <= ch && ch <= 57U) || (65U <= ch && ch <= 90U) || (97U <= ch && ch <= 122U);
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
    if (ch == 45U) {
      if (dots != 2U || !has_digit) return false;
      break;
    }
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
  if (i == len) return dots == 2U && has_digit;

  /* A leading zero is allowed only if the identifier eventually contains a non-digit. */
  i = i + 1U;
  size_t start = i;
  bool numeric = true;
  bool padded = false;
  while (i < len)
    _invariant(text._length == len && start <= i && i <= len)
  {
    uint8_t ch = text[i];
    if (ch == 46U) {
      if (i == start || (numeric && padded)) return false;
      start = i + 1U;
      numeric = true;
      padded = false;
    } else {
      if (!femu_config_identifier_byte(ch)) return false;
      if (ch < 48U || ch > 57U) numeric = false;
      if (i == start) leading_zero = ch == 48U;
      else padded = leading_zero;
    }
    i = i + 1U;
  }
  return i > start && !(numeric && padded);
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
#include "femu_toml_json.h"
#include "femu_regular_file.h"
#include <math.h>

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
#include "femu_authcfg_ac_fields.h"
#include "femu_appcheck_text.h"
#include "femu_appcheck_metadata_pal.h"
#include "femu_ps_error.h"
#include "femu_config_number.h"
#include "femu_config_setting_decide.h"
#include "femu_bytes_decide.h"
#include "femu_svc_decimal.h"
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
  femu_arena_t *scratch; /* The document's arena, for values needed only while reading. */
} cfg_ctx_t;

/* The refusal in the caller's buffer, when it gave one. Always false. */
#define cfg_fail(c, ...) (femu_format_bounded((c)->err, (c)->err != NULL ? (c)->err_cap : 0U, __VA_ARGS__), false)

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

#define cfg_note(c, ...) do { \
  if ((c)->note != NULL) { \
    char text[512]; \
    (c)->note((c)->note_ctx, femu_format_bounded(text, sizeof(text), __VA_ARGS__)); \
  } \
} while (0)

static void cfg_note_ignored(cfg_ctx_t *c, const char *section, femu_slice_t key) {
  cfg_note(c, "%s%s%.*s is not implemented by fireemu and is ignored", section, section[0] != '\0' ? "." : "",
           (int)key.len, (const char *)key.ptr);
}

/* How the reference's shape check names a JSON value's kind (`found a string`). */
/* A string literal as the bytes and length femu_config_same takes. */
#define FEMU_WORD(lit) (const uint8_t *)(lit), sizeof(lit) - 1U

static const char *kind_phrase(const femu_json_val_t *v) {
  static const char *const phrases[] = {"null", "a boolean", "an integer", "a number", "a string", "an array", "an object"};
  return phrases[femu_config_kind_phrase((uint32_t)v->kind)];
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
    static const char *const escapes[] = {"", "\\\"", "\\\\", "\\0", "\\t", "\\n", "\\r"};
    char esc[12];
    uint8_t ch = s.ptr[i];
    uint8_t how = femu_config_quote_escape(ch);
    if (how == 0U) {
      esc[0] = (char)ch;
      esc[1] = '\0';
    } else if (how == 7U) {
      (void)snprintf(esc, sizeof(esc), "\\u{%x}", (unsigned)ch);
    } else {
      strcpy(esc, escapes[how]);
    }
    size_t k = strlen(esc);
    if (!femu_config_quote_room(n, k, cap)) break;
    memcpy(out + n, esc, k);
    n += k;
  }
  out[n++] = '"';
  out[n] = '\0';
}

/* --- Key sets --- */

static bool key_in(femu_slice_t key, const char *const *set, size_t count) {
  for (size_t i = 0U; i < count; i++) {
    if (femu_config_same(key.ptr, key.len, (const uint8_t *)(set[i]), strlen(set[i]))) return true;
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
    "maxConnections", "h2MaxConcurrentStreams", "maxActiveTransactions", "maxWorlds", "worldThreads", "authProject", "authProjectNumbers"};
static const char *const k_functions_keys[] = {
    "manifest", "source", "runner", "maxGlobalConcurrency", "maxOutboxRecords", "eventConcurrency", "unservedTriggers", "isolation", "authBlockingToken",
    "allowLocalhostOrigins", "passthroughEnv", "taskNameReuse", "taskDispatchDeadlineSeconds", "taskRetryDefaults", "taskRetryBackoff", "clock"};
static const char *const k_auth_keys[] = {
    "enabled", "apiKeys", "requireClientApiKey", "projectIssuer", "idTokenSigning", "customTokenSigners",
    "allowUnsignedCustomTokens", "allowUnsignedIdTokens", "allowCrossProjectIdTokens", "idpSigners", "idpAssertions", "providers", "totp", "mfa",
    "authorizedDomains", "multiTenant", "tenants", "tenantIdFormat", "secretMaterialization",
    "forwardInboundCredentials", "improvedEmailPrivacy", "logActionCodes", "passwordPolicy",
    "passwordPolicyOverrides", "signIn", "client", "configOverrides", "blockingFunctions", "quota",
    "quotaSimulation"};
static const char *const k_firestore_keys[] = {
    "apiMode", "assertionPort", "databaseCreateTime", "deletedDatabaseIdCooldownSeconds", "edition", "enforceLimits", "explain",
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

static bool text_language(femu_slice_t tag) {
  if (!tag.len || femu_config_same(tag.ptr, tag.len, FEMU_WORD("auto"))) return true;
  size_t start = 0;
  for (size_t i = 0; i <= tag.len; i++) {
    if (i == tag.len || tag.ptr[i] == '-') {
      size_t n = i - start;
      if (start ? (!n || n > 8) : (n < 2 || n > 3)) return false;
      start = i + 1;
    } else if (!femu_config_text_alpha(tag.ptr[i]) && !(start && tag.ptr[i] >= '0' && tag.ptr[i] <= '9')) return false;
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
    if (!femu_config_same(parts[2*i].ptr, parts[2*i].len, (const uint8_t *)(labels[i]), strlen(labels[i]))) return false;
  if (!femu_services_valid_project_database(parts[1], parts[3]) ||
      femu_firestore_validate_id(parts[5]) != FEMU_PATH_OK || parts[7].len > 128) return false;
  for (size_t i = 0; i < parts[7].len; i++) {
    uint8_t c = parts[7].ptr[i];
    if (!femu_config_text_alpha(c) && !(c >= '0' && c <= '9') && c != '-' && c != '_') return false;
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
  femu_slice_t paths[FEMU_TEXT_INDEX_MAX_FIELDS];
  if (!fields || fields->kind != FEMU_JSON_ARRAY || !femu_config_u64_within(fields->u.array_val.count, 1U, COUNT_OF(paths)))
    return "index.fields must contain 1 to 25 fields";
  for (size_t i = 0; i < fields->u.array_val.count; i++) {
    const femu_json_val_t *field = &fields->u.array_val.items[i], *path = member(field, "fieldPath");
    if (!text_keys(field, TEXT_ARGS("fieldPath", "searchConfig")) || !path || path->kind != FEMU_JSON_STRING ||
        !femu_services_canonical_field_path(path->u.str_val, arena, &paths[i])) return "invalid fieldPath";
    for (size_t j = 0; j < i; j++) if (femu_config_same(paths[i].ptr, paths[i].len, paths[j].ptr, paths[j].len)) return "duplicate fieldPath";
    const femu_json_val_t *config = member(field, "searchConfig"), *text = member(config, "textSpec");
    const femu_json_val_t *geo = member(config, "geoSpec");
    if (!text_keys(config, TEXT_ARGS("textSpec", "geoSpec"))) return "invalid searchConfig";
    if (geo) {
      const femu_json_val_t *disabled = member(geo, "geoJsonIndexingDisabled");
      if (!text_keys(geo, TEXT_ARGS("geoJsonIndexingDisabled")) ||
          (disabled && disabled->kind != FEMU_JSON_BOOL)) return "invalid geoSpec";
      if (!text) continue;
    }
    const femu_json_val_t *specs = member(text, "indexSpecs");
    if (!text_keys(text, TEXT_ARGS("indexSpecs")) ||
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

/* Convert the search fields of an ordinary indexFile into READY definitions. Keep all zero-copy
 * JSON slices in the generation arena so the caller can release its file buffer immediately. */
bool femu_config_nul_at(const femu_json_val_t *v, char *path, size_t cap, size_t at) {
  uint8_t *dst = (uint8_t *)path;
  if (v->kind == FEMU_JSON_STRING) {
    path[at < cap ? at : cap - 1U] = '\0';
    return femu_text_fit(v->u.str_val.ptr, v->u.str_val.len, 0U) != 0U;
  }
  for (size_t i = 0U; v->kind == FEMU_JSON_ARRAY && i < v->u.array_val.count; i++) {
    char index[32];
    int n = snprintf(index, sizeof(index), "[%zu]", i);
    size_t end = femu_format_put_visible(dst, cap - 1U, at, (const uint8_t *)index, (size_t)n, SIZE_MAX);
    if (femu_config_nul_at(&v->u.array_val.items[i], path, cap, end)) return true;
  }
  for (size_t i = 0U; v->kind == FEMU_JSON_OBJECT && i < v->u.object_val.count; i++) {
    femu_slice_t key = v->u.object_val.members[i].key;
    size_t end = at != 0U ? femu_format_put_visible(dst, cap - 1U, at, (const uint8_t *)".", 1U, SIZE_MAX) : 0U;
    end = femu_format_put_visible(dst, cap - 1U, end, key.ptr, key.len, SIZE_MAX);
    path[end < cap ? end : cap - 1U] = '\0';
    if (femu_text_fit(key.ptr, key.len, 0U) != 0U) return true;
    if (femu_config_nul_at(v->u.object_val.members[i].value, path, cap, end)) return true;
  }
  return false;
}

const char *femu_config_file_text_indexes(femu_slice_t source, femu_slice_t project, const char *database,
                                          bool exact, femu_arena_t *arena, femu_json_val_t *out, char diagnostic[128]) {
  diagnostic[0] = 0;
  if (!source.len) return "the file does not parse as JSON"; /* empty file: no zero-byte copy */
  uint8_t *bytes = femu_arena_alloc(arena, source.len);
  if (!bytes) return "out of memory";
  memcpy(bytes, source.ptr, source.len);
  femu_json_val_t root;
  if (femu_json_parse(femu_slice_from_bytes(bytes, source.len), arena, &root) != FEMU_JSON_OK)
    return "the file does not parse as JSON";
  char nul_path[64];
  if (femu_config_nul_at(&root, nul_path, sizeof(nul_path), 0U)) return "the file has a text with U+0000";
  const femu_json_val_t *list = member(&root, "indexes");
  size_t n = list && list->kind == FEMU_JSON_ARRAY ? list->u.array_val.count : 0;
  if (!femu_config_u64_within(n, 0U, FEMU_FS_MAX_COMPOSITE_INDEXES)) return "indexes exceeds the 8192 configuration limit";
  femu_json_val_t *items = femu_arena_calloc(arena, n, sizeof(*items));
  if (n && !items) return "out of memory";
  *out = (femu_json_val_t){.kind = FEMU_JSON_ARRAY, .u.array_val = {items, 0}};
  for (size_t i = 0; i < n; ++i) {
    const femu_json_val_t *index = &list->u.array_val.items[i], *fields = member(index, "fields");
    if (!fields || fields->kind != FEMU_JSON_ARRAY) continue;
    size_t count = fields->u.array_val.count;
    femu_json_val_t *selected = femu_arena_calloc(arena, count, sizeof(*selected));
    if (count && !selected) return "out of memory";
    size_t used = 0;
    for (size_t j = 0; j < count; ++j) {
      const femu_json_val_t *f = &fields->u.array_val.items[j], *spec = member(member(f, "searchConfig"), "textSpec");
      if ((spec && spec->kind == FEMU_JSON_OBJECT) || member(member(f, "searchConfig"), "geoSpec")) selected[used++] = *f;
    }
    if (!used) continue;
    const femu_json_val_t *group = member(index, "collectionGroup");
    if (!group || group->kind != FEMU_JSON_STRING || !group->u.str_val.len) group = member(index, "collectionId");
    if (!group || group->kind != FEMU_JSON_STRING || !group->u.str_val.len) return "missing collectionGroup";
    /* The ordinary index loader validates collection IDs before text definitions in both profiles. */
    char detail[128];
    const char *problem = femu_fs_identifier_problem(group->u.str_val, detail);
    if (problem) {
      snprintf(diagnostic, 128U, "%s", problem);
      return diagnostic;
    }
    size_t cap = project.len + strlen(database) + group->u.str_val.len + 80U;
    char *path = femu_arena_alloc(arena, cap);
    femu_json_val_t *name = femu_arena_alloc(arena, sizeof(*name)), *array = femu_arena_alloc(arena, sizeof(*array));
    femu_json_member_t *members = femu_arena_calloc(arena, 5, sizeof(*members));
    if (!path || !name || !array || !members) return "out of memory";
    int len = snprintf(path, cap, "projects/%.*s/databases/%s/collectionGroups/%.*s/indexes/file-text-%zu",
                       (int)project.len, (const char *)project.ptr, database,
                       (int)group->u.str_val.len, (const char *)group->u.str_val.ptr, i);
    if (len < 0 || (size_t)len >= cap) return "invalid index.name";
    *name = (femu_json_val_t){.kind = FEMU_JSON_STRING, .u.str_val = femu_slice_from_cstr(path)};
    *array = (femu_json_val_t){.kind = FEMU_JSON_ARRAY, .u.array_val = {selected, used}};
    static const char *const keys[] = {"apiScope", "fields", "name", "queryScope", "searchIndexOptions"};
    const femu_json_val_t *values[] = {member(index, keys[0]), array, name, member(index, keys[3]), member(index, keys[4])};
    size_t m = 0;
    for (size_t j = 0; j < COUNT_OF(keys); ++j)
      if (values[j] && values[j]->kind != FEMU_JSON_NULL)
        members[m++] = (femu_json_member_t){femu_slice_from_cstr(keys[j]), values[j]};
    femu_json_val_t entry = {.kind = FEMU_JSON_OBJECT, .u.object_val = {members, m}};
    text_identity_t identity;
    const char *why = text_definition(&entry, arena, &identity);
    if (arena->allocation_failed) return "out of memory";
    if (why && exact) return why;
    if (!why) items[out->u.array_val.count++] = entry;
  }
  return NULL;
}

const char *femu_config_text_entries(const femu_json_val_t *entries, size_t count, size_t first, femu_arena_t *arena,
                                     size_t *at) {
  *at = SIZE_MAX;
  bool failed_before = arena->allocation_failed;
  arena->allocation_failed = false;
  const char *why = NULL;
  text_identity_t *ids = femu_arena_calloc(arena, count, sizeof(*ids));
  for (size_t i = 0; ids && i < count && !why; i++) {
    const femu_json_val_t *index = member(&entries[i], "index");
    if (i < first) {
      if (!text_identity(member(index ? index : &entries[i], "name"), &ids[i])) why = "invalid index.name";
      continue;
    }
    *at = i;
    why = text_definition(&entries[i], arena, &ids[i]);
    size_t in_database = 1;
    for (size_t j = 0; j < i && !why; j++) {
      if (!femu_config_same(ids[i].scope.ptr, ids[i].scope.len, ids[j].scope.ptr, ids[j].scope.len)) continue;
      if (femu_config_same(ids[i].id.ptr, ids[i].id.len, ids[j].id.ptr, ids[j].id.len)) why = "duplicate text index id";
      else if (!femu_config_u64_within(++in_database, 1U, FEMU_FS_MAX_COMPOSITE_INDEXES)) why = "more than 8192 text indexes";
    }
  }
  bool out_of_memory = arena->allocation_failed;
  arena->allocation_failed = failed_before || out_of_memory;
  if (out_of_memory) {
    *at = SIZE_MAX;
    return "out of memory";
  }
  return why;
}

const char *femu_config_text_indexes(femu_slice_t json, femu_arena_t *arena, const femu_json_val_t **out) {
  femu_json_val_t root;
  *out = NULL;
  femu_json_err_t parsed = femu_json_parse(json, arena, &root);
  if (parsed != FEMU_JSON_OK) return parsed == FEMU_JSON_ERR_OOM ? "out of memory" : "invalid JSON";
  char nul_path[64];
  if (femu_config_nul_at(&root, nul_path, sizeof(nul_path), 0U)) return "the file has a text with U+0000";
  const femu_json_val_t *version = member(&root, "schemaVersion"), *entries = member(&root, "indexes");
  if (!version || version->kind != FEMU_JSON_INT64 || !femu_config_i64_within(version->u.int64_val, 1, 1)) return "schemaVersion 1 is required";
  if (!entries || entries->kind != FEMU_JSON_ARRAY) return "indexes must be an array";
  size_t at;
  const char *why = femu_config_text_entries(entries->u.array_val.items, entries->u.array_val.count, 0U, arena, &at);
  if (!why) {
    *out = entries;
    return NULL;
  }
  if (at == SIZE_MAX) return why;
  int need = snprintf(NULL, 0, "indexes[%zu]: %s", at, why);
  char *msg = need > 0 ? femu_arena_alloc(arena, (size_t)need + 1U) : NULL;
  if (!msg) return why;
  snprintf(msg, (size_t)need + 1U, "indexes[%zu]: %s", at, why);
  return msg;
}

const char *femu_config_load_text_indexes(const femu_config_t *cfg, femu_arena_t *arena, const femu_json_val_t **out,
                                          char *detail, size_t capacity) {
  if (!cfg->profile.firestore_enterprise) return "text indexes need firestore.edition = enterprise";
  const char *path = cfg->firestore_text_index_file;
  struct stat st;
  FILE *file = femu_open_regular(path, &st);
  if (file) {
    const size_t limit = 1048576U;
    size_t cap = femu_config_read_cap((int64_t)st.st_size, limit);
    uint8_t *buf = femu_arena_alloc(arena, cap);
    size_t n = buf ? femu_read_regular(buf, cap, file) : 0;
    bool failed = ferror(file);
    fclose(file);
    static const char *const issues[] = {NULL, "out of memory", "cannot read complete text index file",
                                         "text index file exceeds 1 MiB", "text index file grew while being read"};
    uint8_t issue = femu_config_read_issue(buf != NULL, failed, n, cap, limit);
    if (issue != 0U) return issues[issue];
    return femu_config_text_indexes(femu_slice_from_bytes(buf, n), arena, out);
  }
  if (errno == EINVAL) return "not a regular file";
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

/* One member of an object, read by read_settings: the kernels of femu_config_setting_decide.h judge it, and an absent
 * member leaves `out` alone (CFG_VALUE and CFG_TEXT set NULL and the empty text). */
typedef enum {
  CFG_VALUE, /* a value of kind `want`, its keys among `keys` when given: const femu_json_val_t * */
  CFG_TEXT,  /* a string of at least one byte: femu_slice_t */
  CFG_FLAG,  /* bool */
  CFG_TRISTATE, /* femu_tristate_t */
  CFG_EVENT_MODE,
  CFG_WORD,     /* which of `words`: uint8_t */
  CFG_SECOND,   /* whether the second of two words (written twice in `words`): bool */
  CFG_NUMBER    /* a whole number from 1 to `maximum`: uint64_t */
} cfg_type_t;

typedef struct {
  const char *name;
  cfg_type_t type;
  void *out;
  const char *wrong;     /* what the message says of a refused value; NULL: must be an object, or a boolean */
  const char *missing;   /* what it says of an absent one; NULL when the member is optional */
  femu_json_kind_t want;
  bool null_absent;
  bool quote_unknown;    /* a string that is none of `words` is quoted: unknown <path> "..." */
  const char *const *keys;
  size_t key_count;
  const char *words[3];
  uint32_t strict_from;  /* the first word that needs the strict profile; 0 when none does */
  uint64_t maximum;
  bool *given;
  uint32_t option;       /* CFG_OPTION of the development default that the member writes; 0 for none */
} cfg_setting_t;

#define CFG_OPTION(key) ((uint32_t)(key) + 1U)
#define CFG_ABSENT 4U /* what a CFG_WORD starts from, to tell that the member was absent */
#define CFG_OBJECT(member_name, known, to) \
  {.name = (member_name), .type = CFG_VALUE, .want = FEMU_JSON_OBJECT, .keys = (known), .key_count = COUNT_OF(known), .out = (to)}
#define CFG_BOOL(member_name, to) {.name = (member_name), .type = CFG_FLAG, .out = (to)}
#define CFG_SWITCH(member_name, to) {.name = (member_name), .type = CFG_TRISTATE, .out = (to)}
#define READ_SETTINGS(c, obj, prefix, ...)                           \
  read_settings((c), (obj), (prefix), (const cfg_setting_t[]){__VA_ARGS__}, \
                sizeof((const cfg_setting_t[]){__VA_ARGS__}) / sizeof(cfg_setting_t))

/* Reads the members in the order of `rows`; the first one refused is reported by its path. `prefix` is the path of
 * `obj` with its final dot, and an `obj` that is NULL has no members. */
static bool read_settings(cfg_ctx_t *c, const femu_json_val_t *obj, const char *prefix, const cfg_setting_t *rows, size_t count) {
  for (size_t i = 0U; i < count; i++) {
    const cfg_setting_t *s = &rows[i];
    const femu_json_val_t *v = member(obj, s->name);
    bool present = v != NULL, ok = true;
    uint32_t kind = present ? (uint32_t)v->kind : 0U;
    femu_slice_t text = kind == (uint32_t)FEMU_JSON_STRING ? v->u.str_val : femu_slice_from_bytes(NULL, 0U);
    if (s->type == CFG_VALUE || s->type == CFG_TEXT) {
      uint32_t want = s->type == CFG_TEXT ? (uint32_t)FEMU_JSON_STRING : (uint32_t)s->want;
      uint8_t state = femu_config_member_state(present, kind, want, s->missing != NULL, s->null_absent);
      if (state == FEMU_CONFIG_MEMBER_MISSING) return cfg_fail(c, "%s%s %s", prefix, s->name, s->missing);
      present = state != FEMU_CONFIG_MEMBER_ABSENT;
      ok = state != FEMU_CONFIG_MEMBER_WRONG_KIND && !(s->type == CFG_TEXT && present && text.len == 0U);
      if (s->type == CFG_TEXT) *(femu_slice_t *)s->out = text;
      else *(const femu_json_val_t **)s->out = present ? v : NULL;
      if (ok && present && s->keys != NULL) {
        char path[224];
        (void)snprintf(path, sizeof(path), "%s%s", prefix, s->name);
        if (!check_known(c, path, v, s->keys, s->key_count)) return false;
      }
    } else if (s->type == CFG_FLAG || s->type == CFG_TRISTATE) {
      uint8_t flag = femu_config_flag(present, kind, kind == (uint32_t)FEMU_JSON_BOOL && v->u.bool_val);
      ok = flag != FEMU_CONFIG_FLAG_REFUSED;
      if (present && s->type == CFG_FLAG) *(bool *)s->out = flag == FEMU_CONFIG_FLAG_TRUE;
      if (present && s->type == CFG_TRISTATE) *(femu_tristate_t *)s->out = (femu_tristate_t)flag;
    } else if (s->type == CFG_NUMBER) {
      ok = !present || femu_config_unsigned_number(v, 1U, s->maximum, (uint64_t *)s->out) == FEMU_CONFIG_NUMBER_OK;
    } else if (present) {
      const char *const *w = s->words;
      uint8_t word = kind != (uint32_t)FEMU_JSON_STRING ? 3U
                     : femu_config_word(text.ptr, text.len, (const uint8_t *)w[0], strlen(w[0]), (const uint8_t *)w[1],
                                        strlen(w[1]), (const uint8_t *)w[2], strlen(w[2]));
      if (s->type == CFG_EVENT_MODE) {
        bool scaled = kind == FEMU_JSON_STRING && femu_config_same(text.ptr, text.len, FEMU_WORD("scaled"));
        uint8_t mode = femu_config_event_mode(present, word, scaled);
        if (mode == 255U) return cfg_fail(c, "%s%s %s", prefix, s->name, s->wrong);
        *(uint8_t *)s->out = mode;
        continue;
      }
      uint8_t refusal = femu_config_word_refusal(word, s->strict_from, c->cfg->profile.kind == FEMU_PROFILE_STRICT);
      if (refusal == 2U) return cfg_fail(c, "%s%s \"%s\" requires the strict profile", prefix, s->name, w[word]);
      if (refusal == 1U && s->quote_unknown && kind == (uint32_t)FEMU_JSON_STRING) {
        char quoted[160];
        debug_quote(text, quoted, sizeof(quoted));
        return cfg_fail(c, "unknown %s%s %s", prefix, s->name, quoted);
      }
      ok = refusal == 0U;
      if (s->type == CFG_WORD) *(uint8_t *)s->out = word;
      else *(bool *)s->out = word == 1U;
    }
    if (!ok) {
      const char *wrong = s->type == CFG_VALUE ? "must be an object" : "must be a boolean";
      return cfg_fail(c, "%s%s %s", prefix, s->name, s->wrong != NULL ? s->wrong : wrong);
    }
    if (s->given != NULL) *s->given = present;
    if (s->option != 0U) c->cfg->profile.explicit_keys |= (uint32_t)present << (s->option - 1U);
  }
  return true;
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
    if (!femu_config_user_text_ok(text.ptr, text.len)) return cfg_fail(c, "remoteConfig.updateUser.%s must be a string of 1 to 512 characters without control characters", fields[i]);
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
  return value->kind == FEMU_JSON_STRING && femu_config_same(value->u.str_val.ptr, value->u.str_val.len, (const uint8_t *)(mode), strlen(mode));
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
      if (femu_config_same(overlap->u.str_val.ptr, overlap->u.str_val.len, (const uint8_t *)(values[i]), strlen(values[i]))) {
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
    if (cap->kind != FEMU_JSON_INT64 || !femu_config_i64_within(cap->u.int64_val, 1, 100000)) {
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
  uint8_t issue = femu_config_text_issue(s.ptr, s.len, FEMU_CONFIG_MAX_PATH, true);
  if (issue == 1U) return cfg_fail(c, "%s must not be empty", name);
  if (issue == 2U) return cfg_fail(c, "%s is longer than %u bytes", name, FEMU_CONFIG_MAX_PATH - 1U);
  if (issue == 3U) return cfg_fail(c, "%s must be a path without control characters", name);
  memcpy(out, s.ptr, s.len);
  out[s.len] = '\0';
  return true;
}

/* --- Sections --- */

/* CLIの起動時に指定された値を、各サービスの設定を読む前に適用する。 */
_Thread_local const char *femu_config_cli_profile;

static bool read_profile(cfg_ctx_t *c, const femu_json_val_t *root) {
  femu_profile_t *p = &c->cfg->profile;
  const femu_json_val_t *v = member(root, "profile");
  if (v != NULL) {
    if (v->kind != FEMU_JSON_STRING) return cfg_fail(c, "profile must be a string");
    femu_profile_kind_t kind;
    if (!femu_profile_parse(v->u.str_val, &kind)) {
      if (femu_config_same(v->u.str_val.ptr, v->u.str_val.len, FEMU_WORD("firebase"))) {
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
  if (femu_config_cli_profile) {
    femu_profile_kind_t kind;
    if (!femu_profile_parse(femu_slice_from_cstr(femu_config_cli_profile), &kind)) return cfg_fail(c, "invalid --profile");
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
static bool auth_copy(cfg_ctx_t *c, femu_slice_t s, femu_slice_t *out);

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
    uint32_t cp = femu_config_utf8_value(s.ptr, i, step);
    if (!femu_firestore_location_cp_ok(cp)) return false;
    i += step;
  }
  return true;
}

static bool config_catalog_id(femu_slice_t value, const char *prefix) {
  return femu_config_catalog_id(value.ptr, value.len, (const uint8_t *)prefix, strlen(prefix));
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
    if (!femu_config_u64_within(cfg->ttl_sweep_seconds, 1U, 259200U))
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
    uint8_t refusal = femu_config_mode_refusal(mode, c->cfg->profile.kind == FEMU_PROFILE_STRICT);
    if (refusal == 1U) return cfg_fail(c, "hosting.%s must be \"%s\" or \"%s\"", key, defaults[i], exact[i]);
    if (refusal == 2U)
      return cfg_fail(c, "hosting.%s \"%s\" requires the strict profile", key, exact[i]);
    *fields[i] = mode != 0;
    if (v) c->cfg->profile.explicit_keys |= 1U << (i ? FEMU_DEVDEF_HOSTING_CLIENT_COUNTRY : FEMU_DEVDEF_HOSTING_CACHE_CONTROL);
  }
  return true;
}

static bool severity(cfg_ctx_t *c, const char *path, const femu_json_val_t *v, bool allow_id) {
  if (!v || v->kind != FEMU_JSON_STRING) return cfg_fail(c, "%s must be a string", path);
  static const char *const names[] = {"notice", "warning", "critical"};
  if (key_in(v->u.str_val, names, COUNT_OF(names)) || (allow_id && femu_config_limit_id(v->u.str_val.ptr, v->u.str_val.len))) return true;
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
    if (!femu_config_u64_within(points, 1U, 10000U)) return cfg_fail(c, "%s.basisPoints must be an integer from 1 through 10000", name);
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
    if (!config_catalog_id(v->u.str_val, prefixes[i]) &&
        (i || !config_catalog_id(v->u.str_val, "firestore-enterprise-native-")))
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
    if (!femu_config_limit_id(key.ptr, key.len)) {
      debug_quote(key, path, sizeof(path));
      return cfg_fail(c, "limits.perLimitWarningThresholds has an invalid limit id %s", path);
    }
    femu_format_bounded(path, sizeof(path), "limits.perLimitWarningThresholds.%.*s", (int)key.len, (const char *)key.ptr);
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
  if (v && !femu_config_same(v->u.str_val.ptr, v->u.str_val.len, FEMU_WORD("off"))) {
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
  c->cfg->firestore_billing_enabled = billing && billing->u.bool_val;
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
  static const char at[] = "firestore.";
  static const char location_rule[] = "must be a non-empty string without whitespace or control characters";
  femu_config_t *cfg = c->cfg;
  femu_profile_t *p = &cfg->profile;
  const femu_json_val_t *fs = member(root, "firestore");
  if (fs == NULL) return true;
  c->cfg->firestore_section = true;
  if (fs->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "firestore must be an object, found %s", kind_phrase(fs));
  if (!check_known(c, "firestore", fs, k_firestore_keys, COUNT_OF(k_firestore_keys))) return false;
  const femu_json_val_t *edition = member(fs, "edition");
  if (edition != NULL && edition->kind != FEMU_JSON_STRING) {
    return cfg_fail(c, "firestore.edition must be a string (one of \"standard\", \"enterprise\"), found %s", kind_phrase(edition));
  }
  if (edition != NULL) c->cfg->firestore_edition_explicit = true;
  if (!READ_SETTINGS(c, fs, at,
                     {.name = "edition", .type = CFG_SECOND, .words = {"standard", "enterprise", "enterprise"},
                      .quote_unknown = true, .out = &p->firestore_enterprise}) ||
      !read_firestore_bounds(c, fs)) {
    return false;
  }
  const femu_json_val_t *rules = member(fs, "rules");
  if (rules != NULL && rules->kind != FEMU_JSON_STRING) {
    return cfg_fail(c, "firestore.rules must be a string, found %s", kind_phrase(rules));
  }
  const femu_json_val_t *created, *location;
  if (!READ_SETTINGS(c, fs, at,
                     {.name = "databaseCreateTime", .type = CFG_VALUE, .want = FEMU_JSON_STRING,
                      .wrong = "must be an RFC 3339 string", .out = &created, .given = &cfg->has_firestore_create_time})) {
    return false;
  }
  size_t byte = 0U;
  if (created != NULL && femu_parse_rfc3339(created->u.str_val, &cfg->firestore_create_time, &byte) != FEMU_CLOCK_OK) {
    return cfg_fail(c, "firestore.databaseCreateTime: invalid RFC 3339 timestamp at byte %zu: expected %s", byte,
                    femu_rfc3339_expected(created->u.str_val, byte));
  }
  const femu_json_val_t *cooldown = member(fs, "deletedDatabaseIdCooldownSeconds");
  if (cooldown != NULL) {
    if (cooldown->kind != FEMU_JSON_INT64 || !femu_config_i64_within(cooldown->u.int64_val, 0, 300)) {
      return cfg_fail(c, "firestore.deletedDatabaseIdCooldownSeconds must be a whole number of seconds from 0 to "
                         "production's 300");
    }
    cfg->has_deleted_database_id_cooldown = true;
    cfg->deleted_database_id_cooldown_seconds = cooldown->u.int64_val;
  }
  /* `firestore.indexFile`: the default database's `firestore.indexes.json` (reference `config.rs` 6591, which reads
   * any other kind as absent). An empty path, control characters or an oversized one are refused here. */
  const femu_json_val_t *index_file = member(fs, "indexFile");
  if (index_file != NULL && index_file->kind == FEMU_JSON_STRING &&
      !read_path(c, "firestore.indexFile", index_file, cfg->firestore_index_file)) {
    return false;
  }
  if (!READ_SETTINGS(c, fs, at,
                     {.name = "location", .type = CFG_VALUE, .want = FEMU_JSON_STRING, .wrong = location_rule, .out = &location})) {
    return false;
  }
  if (location != NULL) {
    if (!firestore_location_valid(location->u.str_val)) return cfg_fail(c, "firestore.location %s", location_rule);
    if (!auth_copy(c, location->u.str_val, &p->firestore_location)) return cfg_fail(c, "out of memory");
  }
  uint8_t missing = CFG_ABSENT;
  if (!READ_SETTINGS(c, fs, at,
                     CFG_BOOL("assertionPort", &p->firestore_assertion_port),
                     {.name = "missingIndexes", .type = CFG_WORD, .words = {"report", "refuse", "refuse"}, .strict_from = 1U,
                      .wrong = "must be \"report\" or \"refuse\"", .out = &missing},
                     {.name = "listenStreamLifetime", .type = CFG_SECOND, .words = {"unlimited", "oneHour", "oneHour"},
                      .strict_from = 1U, .wrong = "must be \"oneHour\" or \"unlimited\"",
                      .out = &p->listen_stream_lifetime_one_hour,
                      .option = CFG_OPTION(FEMU_DEVDEF_FIRESTORE_LISTEN_STREAM_LIFETIME)})) {
    return false;
  }
  if (missing != CFG_ABSENT) p->missing_indexes = missing == 1U ? FEMU_MISSING_INDEXES_REFUSE : FEMU_MISSING_INDEXES_REPORT;
  const femu_json_val_t *limits = member(fs, "enforceLimits");
  if (limits != NULL && limits->kind != FEMU_JSON_BOOL) {
    return cfg_fail(c, "firestore.enforceLimits must be a boolean, found %s", kind_phrase(limits));
  }
  if (limits != NULL) p->enforce_limits = limits->u.bool_val;
  const femu_json_val_t *pipeline = member(fs, "pipeline");
  static const char *const k_constants[][2] = {{"unknownStagePolicy", "reject"}, {"writeStagePolicy", "reject-unimplemented"}};
  for (size_t i = 0U; pipeline != NULL && i < COUNT_OF(k_constants); i++) {
    const femu_json_val_t *only = member(pipeline, k_constants[i][0]);
    if (only == NULL) continue;
    if (only->kind != FEMU_JSON_STRING) {
      return cfg_fail(c, "firestore.pipeline.%s must be a string (one of \"%s\"), found %s", k_constants[i][0], k_constants[i][1], kind_phrase(only));
    }
    if (!femu_slice_eq(only->u.str_val, femu_slice_from_cstr(k_constants[i][1]))) {
      return cfg_fail(c, "firestore.pipeline.%s must be one of \"%s\"", k_constants[i][0], k_constants[i][1]);
    }
  }
  static const char *const k_read[] = {"apiMode", "assertionPort", "history", "textIndexDefinitionFile", "ttlSweepIntervalSeconds",
                                       "databaseCreateTime", "deletedDatabaseIdCooldownSeconds", "edition", "enforceLimits",
                                       "indexFile", "listenStreamLifetime", "location", "missingIndexes"};
  for (size_t i = 0U; i < fs->u.object_val.count; i++) {
    femu_slice_t key = fs->u.object_val.members[i].key;
    if (key_in(key, k_read, COUNT_OF(k_read))) continue;
    if (femu_config_same(key.ptr, key.len, FEMU_WORD("rules"))) {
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
    bool serve = unknown->kind == FEMU_JSON_STRING && femu_config_same(unknown->u.str_val.ptr, unknown->u.str_val.len, FEMU_WORD("serve"));
    bool refuse = unknown->kind == FEMU_JSON_STRING && femu_config_same(unknown->u.str_val.ptr, unknown->u.str_val.len, FEMU_WORD("refuse"));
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
  /* femu_config_number_issue (proved) chooses the issue; this only words it. */
  switch (femu_config_unsigned_number(v, minimum, maximum, out)) {
    case FEMU_CONFIG_NUMBER_OK:
      return true;
    case FEMU_CONFIG_NUMBER_LOW:
      return cfg_fail(c, "%s.%s must be at least %" PRIu64, section, name, minimum);
    case FEMU_CONFIG_NUMBER_HIGH:
      return cfg_fail(c, "%s.%s must be at most %" PRIu64, section, name, maximum);
    case FEMU_CONFIG_NUMBER_HINT: {
      char number[FEMU_JSON_F64_MAX_BYTES];
      if (!femu_json_format_f64(v->u.double_val, number)) return cfg_fail(c, "cannot format number");
      char whole[320]; /* the longest double has 309 digits */
      (void)snprintf(whole, sizeof(whole), "%.0f", v->u.double_val);
      return cfg_fail(c, "%s.%s must be an integer, found %s (write %s)", section, name, number, whole);
    }
    default:
      return cfg_fail(c, "%s.%s must be an integer, found %s", section, name, kind_phrase(v));
  }
}

static bool read_port(cfg_ctx_t *c, const femu_json_val_t *d, const char *name, bool *has, uint16_t *port) {
  const femu_json_val_t *v = member(d, name);
  if (v == NULL) return true;
  uint64_t number = 0U;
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
       (member(d, "maxConnections") != NULL && !read_schema_number(c, member(d, "maxConnections"), "daemon", "maxConnections",
          1U, 16384U, &cfg->max_connections)) ||
       (member(d, "h2MaxConcurrentStreams") != NULL && !read_schema_number(c, member(d, "h2MaxConcurrentStreams"), "daemon", "h2MaxConcurrentStreams",
          1U, 4096U, &cfg->h2_max_concurrent_streams)) ||
       (member(d, "maxActiveTransactions") != NULL && !read_schema_number(c, member(d, "maxActiveTransactions"), "daemon", "maxActiveTransactions",
          1U, 16384U, &cfg->max_active_transactions)) ||
       (member(d, "maxWorlds") != NULL && !read_schema_number(c, member(d, "maxWorlds"), "daemon", "maxWorlds",
          1U, 1024U, &cfg->max_worlds)) ||
       !read_port(c, d, "pubsubPort", &cfg->has_pubsub_port, &cfg->pubsub_port) ||
       (member(d, "seed") != NULL && !read_schema_number(c, member(d, "seed"), "daemon", "seed", 0U, UINT64_MAX,
                                                          &cfg->functions_seed)) ||
       !read_port(c, d, "storagePort", &cfg->has_storage_port, &cfg->storage_port) ||
       !read_port(c, d, "tasksPort", &cfg->has_tasks_port, &cfg->tasks_port) ||
       !read_port(c, d, "eventarcPort", &cfg->has_eventarc_port, &cfg->eventarc_port) ||
       !read_port(c, d, "loggingPort", &cfg->has_logging_port, &cfg->logging_port) ||
       !read_port(c, d, "hubPort", &cfg->has_hub_port, &cfg->hub_port) ||
       !read_port(c, d, "uiPort", &cfg->has_ui_port, &cfg->ui_port))) return false;
  const femu_json_val_t *threads = d ? member(d, "worldThreads") : NULL;
  cfg->has_world_threads = threads != NULL;
  if (threads) {
    cfg->world_threads_auto = threads->kind == FEMU_JSON_STRING &&
                              femu_config_same(threads->u.str_val.ptr, threads->u.str_val.len, FEMU_WORD("auto"));
    uint64_t value = 0;
    if (!cfg->world_threads_auto && !read_schema_number(c, threads, "daemon", "worldThreads", 0, 256, &value))
      return false;
    cfg->world_threads = (uint32_t)value;
  }
  cfg->has_functions_seed = d != NULL && member(d, "seed") != NULL;
  const femu_json_val_t *records = member(member(root, "functions"), "maxOutboxRecords");
  if (records && !read_schema_number(c, records, "functions", "maxOutboxRecords", 1U, 262144U,
                                     &cfg->functions_max_outbox_records)) return false;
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

/* Room in the Auth arena for `count` rows; never NULL. The failure is reported. */
static void *auth_rows(cfg_ctx_t *c, size_t count, size_t row) {
  femu_arena_t *arena = auth_arena(c);
  void *rows = arena != NULL ? femu_arena_alloc(arena, count * row) : NULL;
  if (rows == NULL) (void)cfg_fail(c, "out of memory");
  return rows;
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
    if (!femu_config_auth_project_ok(project.ptr, project.len)) return cfg_fail(c, "invalid Auth project ID in number mapping");
    const femu_json_val_t *n = v->u.object_val.members[i].value;
    uint64_t number = 0U;
    bool number_ok = n->kind == FEMU_JSON_STRING && n->u.str_val.len > 0U && n->u.str_val.ptr[0] != '0' &&
                     femu_svc_decimal_bounded(n->u.str_val.ptr, 0U, n->u.str_val.len, UINT64_MAX, &number);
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
  const femu_json_val_t *d, *start;
  uint8_t times = CFG_ABSENT, clock = CFG_ABSENT;
  if (!READ_SETTINGS(c, root, "", CFG_OBJECT("daemon", k_daemon_keys, &d))) return false;
  if (d == NULL) return true;
  if (!READ_SETTINGS(c, d, "daemon.",
                     {.name = "callerTimes", .type = CFG_WORD, .words = {"clock", "clockOrWall", "clockOrWall"},
                      .wrong = "must be \"clock\" or \"clockOrWall\"", .out = &times},
                     {.name = "clockStart", .type = CFG_VALUE, .want = FEMU_JSON_STRING,
                      .wrong = "must be an RFC 3339 time string", .out = &start, .given = &cfg->has_clock_start})) {
    return false;
  }
  if (times != CFG_ABSENT) {
    cfg->task_clock_only_caller_times = times == 0U;
    cfg->profile.caller_times_clock = times == 0U;
    cfg->profile.explicit_keys |= 1U << FEMU_DEVDEF_DAEMON_CALLER_TIMES;
  }
  size_t at = 0U;
  if (start != NULL && femu_parse_rfc3339(start->u.str_val, &cfg->clock_start, &at) != FEMU_CLOCK_OK) {
    return cfg_fail(c, "daemon.clockStart: invalid RFC 3339 timestamp at byte %zu", at);
  }
  const femu_json_val_t *project = member(d, "authProject");
  if (project != NULL) {
    if (project->kind != FEMU_JSON_STRING) return cfg_fail(c, "daemon.authProject must be a string, found %s", kind_phrase(project));
    if (!auth_copy(c, project->u.str_val, &cfg->auth_project)) return cfg_fail(c, "out of memory");
  }
  const femu_json_val_t *numbers = member(d, "authProjectNumbers");
  if (numbers != NULL && !read_auth_project_numbers(c, numbers)) return false;
  if (!READ_SETTINGS(c, d, "daemon.",
                     {.name = "clock", .type = CFG_WORD, .words = {"realtime", "frozen", "frozen"},
                      .wrong = "must be \"realtime\" or \"frozen\"", .out = &clock})) {
    return false;
  }
  /* `clock_frozen`: `daemon.clock` decides; without it a pinned start stands still. */
  uint8_t state = femu_config_daemon_clock(clock, cfg->has_clock_start);
  cfg->clock_realtime = state == 2U;
  cfg->clock_frozen = state == 1U;
  static const char *const k_read[] = {"storagePort", "firestorePort", "httpPort", "functionsPort", "hostingPort", "pubsubPort",
                                       "databasePort", "hubPort", "loggingPort", "uiPort", "clockStart", "clock", "callerTimes", "authProject",
                                       "maxConnections", "h2MaxConcurrentStreams", "maxActiveTransactions", "maxWorlds", "worldThreads", "authProjectNumbers", "tasksPort", "eventarcPort", "seed"};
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
    bool summary = denial->kind == FEMU_JSON_STRING && femu_config_same(denial->u.str_val.ptr, denial->u.str_val.len, FEMU_WORD("summary"));
    bool off = denial->kind == FEMU_JSON_STRING && femu_config_same(denial->u.str_val.ptr, denial->u.str_val.len, FEMU_WORD("off"));
    if (!summary && !off) return cfg_fail(c, "rules.denialLog must be \"summary\" or \"off\"");
    c->cfg->profile.rules_denial_log = summary;
  }
  const femu_json_val_t *exec_mode = member(r, "executionMode");
  if (exec_mode != NULL && exec_mode->kind == FEMU_JSON_STRING) {
    if (femu_config_same(exec_mode->u.str_val.ptr, exec_mode->u.str_val.len, FEMU_WORD("disabled"))) {
      c->cfg->rules_disabled = true;
    } else if (!femu_config_same(exec_mode->u.str_val.ptr, exec_mode->u.str_val.len, FEMU_WORD("native")) &&
               !femu_config_same(exec_mode->u.str_val.ptr, exec_mode->u.str_val.len, FEMU_WORD("admin-bypass"))) {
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
    bool text = name->kind == FEMU_JSON_STRING;
    const char *why = text ? femu_storage_bucket_name_violation(name->u.str_val) : NULL;
    uint8_t refusal = femu_config_item_refusal(text, why != NULL ? 1U : 0U);
    if (refusal == 1U) return cfg_fail(c, "storage.%s[%zu] must be a bucket name string", key, i);
    if (refusal != 0U) {
      char quoted[512];
      debug_quote(name->u.str_val, quoted, sizeof(quoted));
      return cfg_fail(c, "storage.%s[%zu] %s is not a bucket name Cloud Storage accepts: %s", key, i, quoted, why);
    }
    if (!femu_storage_settings_add(settings, list, name->u.str_val)) return cfg_fail(c, "out of memory");
  }
  return true;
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
  if (femu_config_mode_refusal(v->u.object_val.count > 0U ? 1U : 0U, c->cfg->profile.kind == FEMU_PROFILE_STRICT) == 2U) {
    return cfg_fail(c, "storage.cors requires the strict profile");
  }
  return true;
}

static bool read_storage(cfg_ctx_t *c, const femu_json_val_t *root) {
  static const char whole[] = "must be a whole number of bytes, at least 1";
  femu_profile_t *p = &c->cfg->profile;
  const femu_json_val_t *s = member(root, "storage"), *keys;
  if (s == NULL) return true;
  c->cfg->storage_section = true;
  if (s->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "storage must be an object, found %s", kind_phrase(s));
  uint8_t defaults = CFG_ABSENT, undeclared = CFG_ABSENT;
  /* inspect_json checks byte limits before buckets and their policies, regardless of document order. */
  if (!READ_SETTINGS(c, s, "storage.",
                     {.name = "maxObjectBytes", .type = CFG_NUMBER, .maximum = FEMU_STORAGE_CONFIG_MAX_OBJECT_BYTES,
                      .wrong = "must be a whole number of bytes between 1 and 2143289343", .out = &p->storage_max_object_bytes},
                     {.name = "bufferedBodyBudgetBytes", .type = CFG_NUMBER, .maximum = INT32_MAX,
                      .wrong = "must be a whole number of bytes between 1 and 2147483647",
                      .out = &p->storage_buffered_body_budget_bytes},
                     {.name = "maxStoredBytes", .type = CFG_NUMBER, .maximum = UINT64_MAX, .wrong = whole,
                      .out = &p->storage_max_stored_bytes},
                     {.name = "spillObjectBytes", .type = CFG_NUMBER, .maximum = UINT64_MAX, .wrong = whole,
                      .out = &p->storage_spill_object_bytes}) ||
      !read_storage_buckets(c, s, "buckets", FEMU_STORAGE_LIST_BUCKETS) ||
      !READ_SETTINGS(c, s, "storage.",
                     {.name = "defaultBucket", .type = CFG_WORD, .words = {"both", "firebasestorage.app", "appspot.com"},
                      .wrong = "must be \"both\", \"firebasestorage.app\" or \"appspot.com\"", .out = &defaults})) {
    return false;
  }
  if (defaults != CFG_ABSENT) {
    femu_storage_settings_t *settings = storage_settings(c);
    if (settings == NULL) return cfg_fail(c, "out of memory");
    settings->default_buckets = (femu_storage_default_buckets_t)defaults;
  }
  /* The emulator profile creates every bucket on first use, as the official emulator does: the other words need strict. */
  if (!read_storage_buckets(c, s, "publicBuckets", FEMU_STORAGE_LIST_PUBLIC_BUCKETS) || !read_storage_cors(c, s) ||
      !READ_SETTINGS(c, s, "storage.",
                     {.name = "signedUrlKeys", .type = CFG_VALUE, .want = FEMU_JSON_ARRAY,
                      .wrong = "must be an array of file paths", .out = &keys})) {
    return false;
  }
  /* V4 signing keys: service-account files, resolved like the other paths and read by femu_storage_settings_load_keys. */
  size_t count = keys != NULL ? keys->u.array_val.count : 0U;
  if (!femu_config_u64_within(count, 0U, FEMU_STORAGE_SIGNER_MAX_KEYS)) {
    return cfg_fail(c, "storage.signedUrlKeys lists more than %u files", FEMU_STORAGE_SIGNER_MAX_KEYS);
  }
  for (size_t i = 0U; i < count; i++) {
    const femu_json_val_t *path = &keys->u.array_val.items[i];
    if (path->kind != FEMU_JSON_STRING || path->u.str_val.len == 0U ||
        !femu_config_no_nul(path->u.str_val.ptr, path->u.str_val.len)) {
      return cfg_fail(c, "storage.signedUrlKeys[%zu] must be a non-empty file path string", i);
    }
    femu_storage_settings_t *settings = storage_settings(c);
    if (settings == NULL || !femu_storage_settings_add(settings, FEMU_STORAGE_LIST_KEY_PATHS, path->u.str_val)) {
      return cfg_fail(c, "out of memory");
    }
  }
  if (count > 0U && p->kind != FEMU_PROFILE_STRICT) return cfg_fail(c, "storage.signedUrlKeys requires the strict profile");
  if (!READ_SETTINGS(c, s, "storage.",
                     {.name = "undeclaredBuckets", .type = CFG_WORD, .words = {"create", "warn", "refuse"}, .strict_from = 1U,
                      .wrong = "must be \"create\", \"warn\" or \"refuse\"", .out = &undeclared,
                      .option = CFG_OPTION(FEMU_DEVDEF_STORAGE_UNDECLARED_BUCKETS)})) {
    return false;
  }
  if (undeclared != CFG_ABSENT) p->undeclared_buckets = (femu_undeclared_buckets_t)undeclared;
  if (!check_known(c, "storage", s, k_storage_keys, COUNT_OF(k_storage_keys))) return false;
  static const char *const k_constants[][2] = {{"mode", "native"}, {"objectNameNormalization", "preserve"}};
  for (size_t i = 0U; i < COUNT_OF(k_constants); i++) {
    const femu_json_val_t *only = member(s, k_constants[i][0]);
    if (only == NULL) continue;
    if (only->kind != FEMU_JSON_STRING) {
      return cfg_fail(c, "storage.%s must be a string (one of \"%s\"), found %s", k_constants[i][0], k_constants[i][1], kind_phrase(only));
    }
    if (!femu_slice_eq(only->u.str_val, femu_slice_from_cstr(k_constants[i][1]))) {
      return cfg_fail(c, "storage.%s must be one of \"%s\"", k_constants[i][0], k_constants[i][1]);
    }
  }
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
  if (runner->kind != FEMU_JSON_ARRAY || !femu_config_u64_within(runner->u.array_val.count, 1U, SIZE_MAX)) {
    return cfg_fail(c, "%s", error);
  }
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
    if (!femu_config_no_nul(arg.ptr, arg.len)) {
      return cfg_fail(c, "functions.runner cannot contain NUL bytes");
    }
    command[i] = malloc(arg.len + 1U);
    if (command[i] == NULL) return cfg_fail(c, "out of memory reading functions.runner");
    if (arg.len != 0U) memcpy(command[i], arg.ptr, arg.len);
    command[i][arg.len] = '\0';
  }
  return true;
}

#include "femu_source_display.h"

static bool read_functions(cfg_ctx_t *c, const femu_json_val_t *root) {
  static const char at[] = "functions.";
  femu_config_t *cfg = c->cfg;
  femu_profile_t *p = &cfg->profile;
  const femu_json_val_t *f = member(root, "functions"), *clock;
  if (f == NULL) return true;
  c->cfg->functions_section = true;
  if (f->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "functions must be an object, found %s", kind_phrase(f));
  if (!check_known(c, "functions", f, k_functions_keys, COUNT_OF(k_functions_keys))) return false;
  const femu_json_val_t *names = member(f, "passthroughEnv");
  if (names) {
    if (names->kind != FEMU_JSON_ARRAY) return cfg_fail(c, "functions.passthroughEnv must be an array");
    size_t used = 0U;
    for (size_t i = 0; i < names->u.array_val.count; ++i) {
      const femu_json_val_t *name = &names->u.array_val.items[i];
      if (name->kind != FEMU_JSON_STRING ||
          !femu_fn_env_validate_user_key(true, (const char *)name->u.str_val.ptr, name->u.str_val.len, NULL, 0U))
        return cfg_fail(c, "invalid or reserved functions.passthroughEnv name");
      if (name->u.str_val.len + (i != 0U) >= sizeof p->functions_passthrough_env - used)
        return cfg_fail(c, "functions.passthroughEnv exceeds 4095 bytes");
      if (i) p->functions_passthrough_env[used++] = ',';
      memcpy(p->functions_passthrough_env + used, name->u.str_val.ptr, name->u.str_val.len);
      used += name->u.str_val.len;
    }
    p->functions_passthrough_env[used] = 0;
  }
  uint8_t reuse = CFG_ABSENT, unserved = CFG_ABSENT;
  if (!READ_SETTINGS(c, f, at,
                     CFG_BOOL("allowLocalhostOrigins", &p->functions_allow_localhost_origins),
                     {.name = "taskNameReuse", .type = CFG_WORD, .words = {"retained", "immediate", "production"},
                      .strict_from = 2U, .wrong = "must be \"retained\", \"immediate\" or \"production\"", .out = &reuse,
                      .given = &cfg->functions_task_name_hold_configured,
                      .option = CFG_OPTION(FEMU_DEVDEF_FUNCTIONS_TASK_NAME_REUSE)})) {
    return false;
  }
  if (reuse != CFG_ABSENT) {
    p->functions_task_name_reuse = (femu_task_name_reuse_t)reuse;
    cfg->functions_task_name_hold_ms = femu_config_task_name_hold(reuse);
  }
  const femu_json_val_t *source = member(f, "source");
  if (source != NULL && !femu_source_from_document(c->inspection, source->kind == FEMU_JSON_STRING) &&
      !read_path(c, "functions.source", source, cfg->functions_source)) {
    return false;
  }
  const femu_json_val_t *manifest = member(f, "manifest");
  if (manifest != NULL) {
    if (manifest->kind != FEMU_JSON_STRING) return cfg_fail(c, "functions.manifest must be a string, found %s", kind_phrase(manifest));
    cfg->has_functions_manifest = true;
    /* An empty manifest path is accepted and names no file. */
    if (manifest->u.str_val.len != 0U && !read_path(c, "functions.manifest", manifest, cfg->functions_manifest)) return false;
  }
  const femu_json_val_t *runner = member(f, "runner");
  uint8_t event_mode = 0U;
  bool isolation_given = false;
  if (!READ_SETTINGS(c, f, at,
                     {.name = "authBlockingToken", .type = CFG_SECOND, .words = {"emulated", "production", "production"},
                      .strict_from = 1U, .wrong = "must be \"emulated\" or \"production\"",
                      .out = &p->functions_auth_blocking_token_production,
                      .option = CFG_OPTION(FEMU_DEVDEF_FUNCTIONS_AUTH_BLOCKING_TOKEN)}) ||
      (runner != NULL && !read_functions_runner(c, runner)) ||
      !READ_SETTINGS(c, f, at,
                     {.name = "unservedTriggers", .type = CFG_WORD, .words = {"refuse", "report", "report"},
                      .wrong = "must be \"refuse\" or \"report\"", .out = &unserved},
                     {.name = "eventConcurrency", .type = CFG_EVENT_MODE, .words = {"configured", "production", "serial"},
                      .wrong = "must be configured, production, serial or scaled", .out = &event_mode},
                     {.name = "isolation", .type = CFG_SECOND, .words = {"codebase", "function", "function"},
                      .wrong = "must be \"codebase\" or \"function\"", .out = &p->functions_isolation_function,
                      .given = &isolation_given, .option = CFG_OPTION(FEMU_DEVDEF_FUNCTIONS_ISOLATION)})) {
    return false;
  }
  cfg->functions_event_mode = event_mode;
  if (unserved == 1U) p->functions_report_unserved = true;
  if (femu_config_runner_conflict(runner != NULL, isolation_given, p->functions_isolation_function)) {
    return cfg_fail(c, "functions.isolation \"function\" cannot be combined with functions.runner: "
                       "a custom runner command is started once per codebase");
  }
  if (!READ_SETTINGS(c, f, at, {.name = "clock", .type = CFG_VALUE, .want = FEMU_JSON_OBJECT, .out = &clock})) return false;
  bool *const targets[3] = {&cfg->functions_date_virtual, &cfg->functions_tasks_virtual, &cfg->functions_timers_virtual};
  for (size_t i = 0U; clock != NULL && i < clock->u.object_val.count; ++i) {
    femu_slice_t key = clock->u.object_val.members[i].key;
    unsigned mode = two_way(clock->u.object_val.members[i].value, "real", "virtual");
    uint8_t which = femu_config_clock_entry(
        mode, femu_config_word(key.ptr, key.len, FEMU_WORD("date"), FEMU_WORD("tasks"), FEMU_WORD("timers")));
    if (which == 3U) return cfg_fail(c, "functions.clock.%.*s must be real or virtual", (int)key.len, (const char *)key.ptr);
    if (which == 4U) return cfg_fail(c, "unknown config key functions.clock.%.*s", (int)key.len, (const char *)key.ptr);
    *targets[which] = mode == 1U;
    if (which == 0U) cfg->functions_date_configured = true;
  }
  if (clock != NULL && cfg->functions_timers_virtual && !cfg->functions_date_virtual) {
    return cfg_fail(c, "virtual timers require virtual Date. Set functions.clock.date = \"virtual\"");
  }
  const femu_json_val_t *deadline = member(f, "taskDispatchDeadlineSeconds");
  if (deadline != NULL) {
    if (deadline->kind != FEMU_JSON_INT64 || !femu_config_i64_within(deadline->u.int64_val, 15, 1800)) {
      return cfg_fail(c, "functions.taskDispatchDeadlineSeconds must be an integer from 15 to 1800");
    }
    if (p->kind != FEMU_PROFILE_STRICT) {
      return cfg_fail(c, "functions.taskDispatchDeadlineSeconds requires the strict profile (the emulator profile keeps the "
                         "official emulator's deadline)");
    }
    cfg->functions_task_deadline_seconds = (uint32_t)deadline->u.int64_val;
    p->functions_task_dispatch_deadline_seconds = cfg->functions_task_deadline_seconds;
    p->explicit_keys |= 1U << (unsigned)FEMU_DEVDEF_FUNCTIONS_TASK_DISPATCH_DEADLINE_SECONDS;
  }
  if (!READ_SETTINGS(c, f, at,
                     {.name = "taskRetryDefaults", .type = CFG_SECOND, .words = {"emulated", "production", "production"},
                      .strict_from = 1U, .wrong = "must be \"emulated\" or \"production\"",
                      .out = &p->functions_task_retry_defaults_production,
                      .option = CFG_OPTION(FEMU_DEVDEF_FUNCTIONS_TASK_RETRY_DEFAULTS)},
                     {.name = "taskRetryBackoff", .type = CFG_SECOND, .words = {"declared", "production", "production"},
                      .strict_from = 1U, .wrong = "must be \"declared\" or \"production\"",
                      .out = &p->functions_task_retry_backoff_production,
                      .option = CFG_OPTION(FEMU_DEVDEF_FUNCTIONS_TASK_RETRY_BACKOFF)})) {
    return false;
  }
  static const char *const k_read[] = {"source", "manifest", "runner", "taskNameReuse", "clock", "taskDispatchDeadlineSeconds", "taskRetryDefaults",
                                      "unservedTriggers", "taskRetryBackoff", "maxGlobalConcurrency", "maxOutboxRecords", "eventConcurrency", "isolation", "authBlockingToken",
                                      "allowLocalhostOrigins", "passthroughEnv"};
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
    if (!femu_config_same(delivery->u.str_val.ptr, delivery->u.str_val.len, FEMU_WORD("exactly-once-test"))) {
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

/* `auth.apiKeys`: a non-empty list of keys, each judged by femu_config_api_key_ok. */
static bool read_auth_api_keys(cfg_ctx_t *c, const femu_json_val_t *v) {
  if (v->kind != FEMU_JSON_ARRAY || v->u.array_val.count == 0U) return cfg_fail(c, "auth.apiKeys must be a non-empty array of keys");
  size_t count = v->u.array_val.count;
  femu_slice_t *keys = (femu_slice_t *)auth_rows(c, count, sizeof(*keys));
  if (keys == NULL) return false;
  for (size_t i = 0U; i < count; i++) {
    const femu_json_val_t *k = &v->u.array_val.items[i];
    if (k->kind != FEMU_JSON_STRING || !femu_config_api_key_ok(k->u.str_val.ptr, k->u.str_val.len)) {
      return cfg_fail(c, "auth.apiKeys entries must be non-empty strings of [A-Za-z0-9._-]");
    }
    if (!auth_copy(c, k->u.str_val, &keys[i])) return cfg_fail(c, "out of memory");
  }
  c->cfg->profile.auth_api_keys = keys;
  c->cfg->profile.auth_api_key_count = count;
  return true;
}

/* The project of a service-account address (`service_account_project`, custom_token.rs 70-77):
 * `name@<project>.iam.gserviceaccount.com` or `<project>@appspot.gserviceaccount.com`. */
/* Preserve the diagnostic for invalid components even when the modulus is also too short. */
static const char *auth_rsa_key_error(femu_slice_t n, femu_slice_t e) {
  /* rsa 0.9.10 limits normalized components to 4096 and 33 bits respectively. */
  uint8_t e_first = e.len != 0U ? e.ptr[0] : 0U;
  if (femu_config_rsa_oversized(n.len, e.len, e_first)) return "an RSA public key is not valid";
  if (femu_rsa_public_key_valid(n, e)) return NULL;
  if (femu_config_rsa_short(n.len, n.len != 0U ? n.ptr[0] : 0U, n.len != 0U ? n.ptr[n.len - 1U] : 0U, e.len, e_first)) {
    return "every RSA key must be at least 2048 bits";
  }
  return "an RSA public key is not valid";
}

/* The non-empty `keys` list of a JWK set, or NULL. */
static const femu_json_val_t *jwk_set_keys(const femu_json_val_t *jwks) {
  const femu_json_val_t *keys = member(jwks, "keys");
  return keys != NULL && keys->kind == FEMU_JSON_ARRAY && keys->u.array_val.count != 0U ? keys : NULL;
}

/* One RSA JWK, copied into the configuration: of an identity provider (`check_signing_key`, idp_signers.rs 258-276) or,
 * less strictly, of a custom-token signer (`parse_jwk`, custom_token.rs 172-200). `who` starts the message: the setting
 * and its account or issuer. femu_config_jwk_refusal holds the rules and their order. */
static bool read_jwk(cfg_ctx_t *c, const char *who, const femu_json_val_t *key, bool idp, femu_slice_t *n_be, femu_slice_t *e_be,
                     femu_slice_t *kid_out) {
  static const char *const privates[] = {"d", "p", "q", "dp", "dq", "qi", "oth", "k"};
  static const char *const marks[3][2] = {{"kty", "RSA"}, {"alg", "RS256"}, {"use", "sig"}};
  static const char *const names[2] = {"n", "e"};
  static const char *const why[] = {NULL, "a key carries private members", "every key must have kty RSA",
                                    "every key must have alg RS256", "every key must have use sig",
                                    "every key must be an RS256 key"};
  bool carries_private = false, text[3], same[3];
  for (size_t i = 0U; i < COUNT_OF(privates); i++) carries_private = carries_private || member(key, privates[i]) != NULL;
  for (size_t i = 0U; i < 3U; i++) {
    const femu_json_val_t *v = member(key, marks[i][0]);
    text[i] = v != NULL && v->kind == FEMU_JSON_STRING;
    same[i] = text[i] && femu_config_same(v->u.str_val.ptr, v->u.str_val.len, (const uint8_t *)marks[i][1], strlen(marks[i][1]));
  }
  uint8_t refusal = femu_config_jwk_refusal(idp, carries_private, same[0], text[1], same[1], same[2]);
  if (refusal != 0U) return cfg_fail(c, "%s: %s", who, why[refusal]);
  femu_slice_t number[2];
  bool given[2];
  for (size_t i = 0U; i < 2U; i++) {
    const femu_json_val_t *v = member(key, names[i]);
    given[i] = v != NULL && v->kind == FEMU_JSON_STRING;
    number[i] = given[i] ? v->u.str_val : femu_slice_from_bytes(NULL, 0U);
  }
  if (idp && femu_config_idp_key_long(given[0], number[0].len, given[1], number[1].len)) {
    return cfg_fail(c, "%s: a key's modulus or exponent is too long", who);
  }
  for (size_t i = 0U; i < 2U; i++) {
    femu_slice_t raw;
    if (!given[i] || femu_base64url_decode_ex(number[i], false, c->scratch, &raw) != FEMU_CRYPTO_OK || raw.len == 0U) {
      return cfg_fail(c, "%s: every key needs a base64url %s", who, names[i]);
    }
    size_t zeros = femu_config_leading_zeros(raw.ptr, raw.len);
    number[i] = femu_slice_from_bytes(raw.ptr + zeros, raw.len - zeros);
  }
  const char *error = auth_rsa_key_error(number[0], number[1]);
  if (error != NULL) return cfg_fail(c, "%s: %s", who, error);
  const femu_json_val_t *kid = member(key, "kid");
  femu_slice_t kid_text = kid != NULL && kid->kind == FEMU_JSON_STRING ? kid->u.str_val : femu_slice_from_cstr("");
  if (idp && kid_text.len == 0U) return cfg_fail(c, "%s: every key needs a kid", who);
  return (auth_copy(c, number[0], n_be) && auth_copy(c, number[1], e_be) && auth_copy(c, kid_text, kid_out)) ||
         cfg_fail(c, "out of memory");
}

/* `auth.customTokenSigners` (`CustomTokenTrust::from_jwks`, custom_token.rs 85-104):
 * `{"<service account>": {"keys": [<RSA JWK>, ...]}}`. Every account is checked before any key is read. The project of
 * a service-account address (`service_account_project`, custom_token.rs 70-77) is
 * `name@<project>.iam.gserviceaccount.com` or `<project>@appspot.gserviceaccount.com`. */
static bool read_custom_token_signers(cfg_ctx_t *c, const femu_json_val_t *v) {
  static const char at[] = "auth.customTokenSigners";
  size_t total = 0U, n = 0U;
  char who[160];
  for (size_t i = 0U; i < v->u.object_val.count; i++) {
    femu_slice_t account = v->u.object_val.members[i].key;
    if (!femu_config_service_account(account.ptr, account.len)) {
      debug_quote(account, who, sizeof(who));
      return cfg_fail(c, "%s: %s is not a service-account address", at, who);
    }
    const femu_json_val_t *keys = jwk_set_keys(v->u.object_val.members[i].value);
    if (keys == NULL) {
      return cfg_fail(c, "%s: %.*s: expected a JWK set with at least one key", at, (int)femu_u64_min(account.len, 120U),
                      (const char *)account.ptr);
    }
    total += keys->u.array_val.count;
  }
  femu_profile_signer_key_t *out = (femu_profile_signer_key_t *)auth_rows(c, total, sizeof(*out));
  if (out == NULL) return false;
  for (size_t i = 0U; i < v->u.object_val.count; i++) {
    femu_slice_t account = v->u.object_val.members[i].key;
    const femu_json_val_t *keys = jwk_set_keys(v->u.object_val.members[i].value);
    femu_format_bounded(who, sizeof(who), "%s: %.*s", at, (int)femu_u64_min(account.len, 120U), (const char *)account.ptr);
    for (size_t k = 0U; k < keys->u.array_val.count; k++, n++) {
      if (!read_jwk(c, who, &keys->u.array_val.items[k], false, &out[n].n_be, &out[n].e_be, &out[n].kid)) return false;
      if (!auth_copy(c, account, &out[n].service_account)) return cfg_fail(c, "out of memory");
    }
  }
  c->cfg->profile.auth_custom_token_signers = out;
  c->cfg->profile.auth_custom_token_signer_count = n;
  return true;
}



/* `valid_issuer` (idp_signers.rs 300-305): `https://`, a non-empty host, no query, fragment or white space. */
/* `valid_scopes` (idp_signers.rs 280-298): 1 to 32 scopes of 1 to 128 letters, digits and `._:/-`. */
static bool read_idp_scopes(cfg_ctx_t *c, const femu_json_val_t *v, femu_profile_idp_issuer_t *out) {
  if (v->kind != FEMU_JSON_ARRAY || !femu_config_u64_within(v->u.array_val.count, 1U, 32U)) return false;
  femu_arena_t *arena = auth_arena(c);
  femu_slice_t *scopes =
      arena != NULL ? (femu_slice_t *)femu_arena_alloc(arena, v->u.array_val.count * sizeof(*scopes)) : NULL;
  if (scopes == NULL) return false;
  for (size_t i = 0U; i < v->u.array_val.count; i++) {
    const femu_json_val_t *s = &v->u.array_val.items[i];
    if (s->kind != FEMU_JSON_STRING || !femu_config_scope_ok(s->u.str_val.ptr, s->u.str_val.len)) return false;
    if (!auth_copy(c, s->u.str_val, &scopes[i])) return false;
  }
  out->scopes = scopes;
  out->scope_count = v->u.array_val.count;
  out->has_scopes = true;
  return true;
}

/* `auth.idpSigners` (`IdpSignerTrust::from_jwks`, idp_signers.rs 37-103; config.rs 6906-6911):
 * `{"<https issuer>": {"keys": [<RS256 public JWK with a kid>, ...], "authorization_endpoint"?: "<https URL>",
 * "scopes_supported"?: ["<scope>", ...]}}`, in key order, each issuer judged whole before the next. `valid_issuer`
 * (300-305): `https://`, a non-empty host, no query, fragment or white space. */
static bool read_idp_signers(cfg_ctx_t *c, const femu_json_val_t *v) {
  size_t issuers = v->u.object_val.count, total = 0U, n = 0U;
  for (size_t i = 0U; i < issuers; i++) {
    const femu_json_val_t *keys = jwk_set_keys(v->u.object_val.members[i].value);
    total += keys != NULL ? keys->u.array_val.count : 0U;
  }
  femu_profile_idp_issuer_t *out = (femu_profile_idp_issuer_t *)auth_rows(c, issuers, sizeof(*out));
  femu_profile_idp_key_t *out_keys = (femu_profile_idp_key_t *)auth_rows(c, total, sizeof(*out_keys));
  if (out == NULL || out_keys == NULL) return false;
  for (size_t i = 0U; i < issuers; i++) {
    femu_slice_t issuer = v->u.object_val.members[i].key;
    const femu_json_val_t *jwks = v->u.object_val.members[i].value, *keys = jwk_set_keys(jwks);
    char who[160];
    if (!femu_config_https_url(issuer.ptr, issuer.len)) {
      debug_quote(issuer, who, sizeof(who));
      return cfg_fail(c, "auth.idpSigners: %s is not an https issuer URL without a query or fragment", who);
    }
    femu_format_bounded(who, sizeof(who), "auth.idpSigners: %.*s", (int)femu_u64_min(issuer.len, 120U), (const char *)issuer.ptr);
    if (keys == NULL) return cfg_fail(c, "%s: expected a JWK set with at least one key", who);
    size_t first = n;
    for (size_t k = 0U; k < keys->u.array_val.count; k++, n++) {
      femu_slice_t *kid = &out_keys[n].kid;
      if (!read_jwk(c, who, &keys->u.array_val.items[k], true, &out_keys[n].n_be, &out_keys[n].e_be, kid)) return false;
      if (!auth_copy(c, issuer, &out_keys[n].issuer)) return cfg_fail(c, "out of memory");
      for (size_t j = first; j < n; j++) {
        if (femu_config_same(out_keys[j].kid.ptr, out_keys[j].kid.len, kid->ptr, kid->len)) {
          return cfg_fail(c, "%s: the kid %.*s is repeated", who, (int)femu_u64_min(kid->len, 120U), (const char *)kid->ptr);
        }
      }
    }
    memset(&out[i], 0, sizeof(out[i]));
    if (!auth_copy(c, issuer, &out[i].issuer)) return cfg_fail(c, "out of memory");
    const femu_json_val_t *endpoint = member(jwks, "authorization_endpoint"), *scopes = member(jwks, "scopes_supported");
    if (endpoint != NULL) {
      if (endpoint->kind != FEMU_JSON_STRING || !femu_config_https_url(endpoint->u.str_val.ptr, endpoint->u.str_val.len)) {
        return cfg_fail(c, "%s: authorization_endpoint must be an https URL without a query or fragment", who);
      }
      if (!auth_copy(c, endpoint->u.str_val, &out[i].authorization_endpoint)) return cfg_fail(c, "out of memory");
    }
    if (scopes != NULL && !read_idp_scopes(c, scopes, &out[i])) {
      return cfg_fail(c, "%s: scopes_supported must list 1 to 32 scopes of 1 to 128 letters, digits and ._:/-", who);
    }
  }
  femu_profile_t *p = &c->cfg->profile;
  p->auth_idp_issuers = out;
  p->auth_idp_issuer_count = issuers;
  p->auth_idp_keys = out_keys;
  p->auth_idp_key_count = n;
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
  uint8_t refusal = femu_config_idp_assertions_refusal(mode, strict, has_signers);
  if (refusal == 1U) return cfg_fail(c, "auth.idpAssertions must be \"fixture\" or \"signed\"");
  if (refusal == 2U) return cfg_fail(c, "auth.idpAssertions \"signed\" requires the strict profile");
  if (refusal == 3U) return cfg_fail(c, "auth.idpSigners requires auth.idpAssertions \"signed\"");
  p->auth_idp_assertions_signed = mode == 1U;
  p->explicit_keys |= 1U << (unsigned)FEMU_DEVDEF_AUTH_IDP_ASSERTIONS;
  return true;
}

/* `client.permissions` of the project's Auth configuration and of an override; `prefix` is the path of `obj` with its
 * final dot. */
static bool read_client_permissions(cfg_ctx_t *c, const femu_json_val_t *obj, const char *prefix, bool *given, bool *no_signup,
                                    bool *no_deletion) {
  static const char *const client_keys[] = {"permissions"};
  static const char *const permission_keys[] = {"disabledUserSignup", "disabledUserDeletion"};
  const femu_json_val_t *client, *permissions;
  char path[192];
  *no_signup = *no_deletion = false;
  if (!READ_SETTINGS(c, obj, prefix, CFG_OBJECT("client", client_keys, &client))) return false;
  (void)snprintf(path, sizeof(path), "%sclient.", prefix);
  if (!READ_SETTINGS(c, client, path, CFG_OBJECT("permissions", permission_keys, &permissions))) return false;
  *given = permissions != NULL;
  (void)snprintf(path, sizeof(path), "%sclient.permissions.", prefix);
  return READ_SETTINGS(c, permissions, path, CFG_BOOL("disabledUserSignup", no_signup), CFG_BOOL("disabledUserDeletion", no_deletion));
}

/* `auth.client.permissions` and `auth.signIn`: every shape first, then the test numbers (at most ten E.164 numbers, each
 * with its code as text), then the switches. */
static bool read_auth_project_switches(cfg_ctx_t *c, const femu_json_val_t *auth) {
  static const char *const keys[] = {"allowDuplicateEmails", "email", "anonymous", "phoneNumber"};
  static const char *const email_keys[] = {"enabled", "passwordRequired"};
  static const char *const anon_keys[] = {"enabled"};
  static const char *const phone_keys[] = {"enabled", "testPhoneNumbers"};
  static const char numbers_at[] = "auth.signIn.phoneNumber.testPhoneNumbers: ";
  femu_profile_t *p = &c->cfg->profile;
  const femu_json_val_t *sign_in, *email, *anon, *phone, *numbers;
  bool given, no_signup, no_deletion;
  if (!read_client_permissions(c, auth, "auth.", &given, &no_signup, &no_deletion)) return false;
  if (given) {
    p->auth_client_permissions_explicit = true;
    p->auth_disable_user_signup = no_signup;
    p->auth_disable_user_deletion = no_deletion;
  }
  if (!READ_SETTINGS(c, auth, "auth.", CFG_OBJECT("signIn", keys, &sign_in)) ||
      !READ_SETTINGS(c, sign_in, "auth.signIn.", CFG_OBJECT("email", email_keys, &email),
                     CFG_OBJECT("anonymous", anon_keys, &anon), CFG_OBJECT("phoneNumber", phone_keys, &phone)) ||
      !READ_SETTINGS(c, phone, "auth.signIn.phoneNumber.",
                     {.name = "testPhoneNumbers", .type = CFG_VALUE, .want = FEMU_JSON_OBJECT, .out = &numbers})) {
    return false;
  }
  size_t count = numbers != NULL ? numbers->u.object_val.count : 0U;
  if (!femu_auth_test_phone_count_ok(count)) {
    return cfg_fail(c, "auth.signIn.phoneNumber.testPhoneNumbers holds at most ten numbers");
  }
  for (size_t i = 0U; i < count; i++) {
    femu_slice_t num = numbers->u.object_val.members[i].key;
    const femu_json_val_t *code = numbers->u.object_val.members[i].value;
    if (!femu_auth_e164_valid(num.ptr, num.len)) return cfg_fail_text(c, numbers_at, num, " is not an E.164 number");
    if (code->kind != FEMU_JSON_STRING) {
      return cfg_fail_text(c, "auth.signIn.phoneNumber.testPhoneNumbers: the code of ", num, " is not text");
    }
    memcpy(p->auth_signin_test_phones[i].phone, num.ptr, num.len);
    p->auth_signin_test_phones[i].phone[num.len] = '\0';
    if (!auth_copy(c, code->u.str_val, &p->auth_signin_test_phones[i].code)) return cfg_fail(c, "out of memory");
  }
  if (numbers != NULL) {
    p->auth_signin_test_phones_present = true;
    p->auth_signin_test_phone_count = (uint8_t)count;
  }
  return READ_SETTINGS(c, email, "auth.signIn.email.", CFG_SWITCH("enabled", &p->auth_signin_email_enabled),
                       CFG_SWITCH("passwordRequired", &p->auth_signin_password_required)) &&
         READ_SETTINGS(c, anon, "auth.signIn.anonymous.", CFG_SWITCH("enabled", &p->auth_signin_anonymous_enabled)) &&
         READ_SETTINGS(c, phone, "auth.signIn.phoneNumber.", CFG_SWITCH("enabled", &p->auth_signin_phone_enabled)) &&
         READ_SETTINGS(c, sign_in, "auth.signIn.", CFG_SWITCH("allowDuplicateEmails", &p->auth_duplicate_emails_configured));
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
      (!femu_config_same(state->u.str_val.ptr, state->u.str_val.len, FEMU_WORD("OFF")) &&
       !femu_config_same(state->u.str_val.ptr, state->u.str_val.len, FEMU_WORD("ENFORCE")))) {
    return cfg_fail(c, "%s.enforcementState must be OFF or ENFORCE", path);
  }
  bool enforce = femu_config_same(state->u.str_val.ptr, state->u.str_val.len, FEMU_WORD("ENFORCE"));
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
      if (v_min->kind != FEMU_JSON_INT64 || !femu_config_i64_within(v_min->u.int64_val, 0, (int64_t)UINT32_MAX)) {
        return cfg_fail(c, "%s.minLength must be an integer", cpath);
      }
      min_len = (uint32_t)v_min->u.int64_val;
    }
    if (!femu_auth_password_min_len_ok(min_len)) {
      return cfg_fail(c, "%s.minLength must be between 6 and 30", cpath);
    }
    const femu_json_val_t *v_max = member(cons, "maxLength");
    if (v_max != NULL && v_max->kind != FEMU_JSON_NULL) {
      if (v_max->kind != FEMU_JSON_INT64 || !femu_config_i64_within(v_max->u.int64_val, 0, (int64_t)UINT32_MAX)) {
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

_Static_assert(offsetof(femu_auth_config_override_t, project_id) == offsetof(femu_auth_pw_override_t, project_id) &&
                   offsetof(femu_auth_config_override_t, tenant_id) == offsetof(femu_auth_pw_override_t, tenant_id),
               "read_override_namespace reads the namespace of both kinds of row");

/* The namespace of the override entry at `path`, into row `i` of `rows` (`row` bytes each, the ones before it read):
 * its keys, the project and the optional tenant, and that no earlier entry names the same. `at_root` tells whether it
 * is the default project. */
static bool read_override_namespace(cfg_ctx_t *c, const femu_json_val_t *entry, const char *path, const char *const keys[3],
                                    const char *repeated, void *rows, size_t row, size_t i, bool *at_root) {
  if (entry->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "%s must be an object", path);
  if (!check_known(c, path, entry, keys, 3U)) return false;
  const cfg_setting_t parts[2] = {{.name = "projectId", .type = CFG_VALUE, .want = FEMU_JSON_STRING, .wrong = "must be a string",
                                   .missing = "must be a string"},
                                  {.name = "tenantId", .type = CFG_VALUE, .want = FEMU_JSON_STRING,
                                   .wrong = "must be a non-empty string"}};
  const size_t project_at = offsetof(femu_auth_pw_override_t, project_id), tenant_at = offsetof(femu_auth_pw_override_t, tenant_id);
  uint8_t *bytes = (uint8_t *)rows;
  femu_slice_t id[2];
  char prefix[128];
  (void)snprintf(prefix, sizeof(prefix), "%.*s.", (int)(sizeof(prefix) - 2U), path);
  for (size_t part = 0U; part < 2U; part++) {
    const femu_json_val_t *v;
    cfg_setting_t setting = parts[part];
    setting.out = &v;
    if (!read_settings(c, entry, prefix, &setting, 1U)) return false;
    id[part] = v != NULL ? v->u.str_val : femu_slice_from_bytes(NULL, 0U);
    if (v != NULL && !femu_config_override_id(id[part].ptr, id[part].len)) {
      return cfg_fail(c, "%s%s must be a non-empty project or tenant ID", prefix, setting.name);
    }
  }
  for (size_t j = 0U; j < i; j++) {
    const femu_slice_t *project = (const femu_slice_t *)(const void *)(bytes + j * row + project_at);
    const femu_slice_t *tenant = (const femu_slice_t *)(const void *)(bytes + j * row + tenant_at);
    if (femu_config_same_namespace(project->ptr, project->len, tenant->ptr, tenant->len, id[0].ptr, id[0].len, id[1].ptr, id[1].len)) {
      return cfg_fail(c, "duplicate %s namespace at %s", repeated, path);
    }
  }
  femu_slice_t root = c->cfg->auth_project.len > 0U ? c->cfg->auth_project : femu_slice_from_cstr("demo-app");
  *at_root = femu_config_same(id[0].ptr, id[0].len, root.ptr, root.len);
  femu_slice_t *own_tenant = (femu_slice_t *)(void *)(bytes + i * row + tenant_at);
  *own_tenant = id[1];
  return (auth_copy(c, id[0], (femu_slice_t *)(void *)(bytes + i * row + project_at)) &&
          (id[1].len == 0U || auth_copy(c, id[1], own_tenant))) ||
         cfg_fail(c, "out of memory");
}

/* `auth.configOverrides`: what each project or tenant changes of `auth.client.permissions` and improvedEmailPrivacy. */
static bool read_auth_config_overrides(cfg_ctx_t *c, const femu_json_val_t *v) {
  static const char *const keys[3] = {"projectId", "tenantId", "config"};
  static const char *const config_keys[] = {"client", "improvedEmailPrivacy"};
  femu_profile_t *p = &c->cfg->profile;
  if (v->kind != FEMU_JSON_ARRAY) return cfg_fail(c, "auth.configOverrides must be an array");
  size_t count = v->u.array_val.count;
  if (count == 0U) return true;
  femu_auth_config_override_t *rows = (femu_auth_config_override_t *)auth_rows(c, count, sizeof(*rows));
  if (rows == NULL) return false;
  for (size_t i = 0U; i < count; i++) {
    const femu_json_val_t *entry = &v->u.array_val.items[i], *config;
    femu_auth_config_override_t *row = &rows[i];
    char path[96], prefix[128];
    bool at_root;
    (void)snprintf(path, sizeof(path), "auth.configOverrides[%zu]", i);
    (void)snprintf(prefix, sizeof(prefix), "%s.", path);
    if (!read_override_namespace(c, entry, path, keys, "Auth config", rows, sizeof(*rows), i, &at_root) ||
        !READ_SETTINGS(c, entry, prefix,
                       {.name = "config", .type = CFG_VALUE, .want = FEMU_JSON_OBJECT, .missing = "is required",
                        .keys = config_keys, .key_count = COUNT_OF(config_keys), .out = &config})) {
      return false;
    }
    (void)snprintf(prefix, sizeof(prefix), "%s.config.", path);
    row->improved_email_privacy = false;
    if (!read_client_permissions(c, config, prefix, &row->has_client_permissions, &row->disabled_user_signup,
                                 &row->disabled_user_deletion) ||
        !READ_SETTINGS(c, config, prefix,
                       {.name = "improvedEmailPrivacy", .type = CFG_FLAG, .out = &row->improved_email_privacy,
                        .given = &row->has_improved_email_privacy})) {
      return false;
    }
    if (!femu_auth_override_config_nonempty((uint8_t)row->has_client_permissions, (uint8_t)row->has_improved_email_privacy)) {
      return cfg_fail(c, "%s.config must specify client.permissions or improvedEmailPrivacy", path);
    }
    if (femu_auth_override_duplicates_root(at_root, row->tenant_id.len > 0U, p->auth_client_permissions_explicit,
                                           row->has_client_permissions, p->auth_improved_email_privacy_explicit,
                                           row->has_improved_email_privacy)) {
      return cfg_fail(c, "auth config override at %s duplicates explicitly configured default-project settings", path);
    }
  }
  p->auth_config_overrides = rows;
  p->auth_config_override_count = count;
  return true;
}

/* `auth.passwordPolicyOverrides`: the password policy of each project or tenant. */
static bool read_auth_password_policy_overrides(cfg_ctx_t *c, const femu_json_val_t *v) {
  static const char *const keys[3] = {"projectId", "tenantId", "passwordPolicy"};
  femu_profile_t *p = &c->cfg->profile;
  if (v->kind != FEMU_JSON_ARRAY) return cfg_fail(c, "auth.passwordPolicyOverrides must be an array");
  size_t count = v->u.array_val.count;
  if (count == 0U) return true;
  femu_auth_pw_override_t *rows = (femu_auth_pw_override_t *)auth_rows(c, count, sizeof(*rows));
  if (rows == NULL) return false;
  for (size_t i = 0U; i < count; i++) {
    const femu_json_val_t *entry = &v->u.array_val.items[i];
    char path[96], policy_path[144];
    bool at_root;
    (void)snprintf(path, sizeof(path), "auth.passwordPolicyOverrides[%zu]", i);
    (void)snprintf(policy_path, sizeof(policy_path), "%s.passwordPolicy", path);
    if (!read_override_namespace(c, entry, path, keys, "password policy", rows, sizeof(*rows), i, &at_root)) return false;
    if (femu_auth_pw_override_ambiguous(at_root, rows[i].tenant_id.len > 0U, p->auth_password_policy_present)) {
      return cfg_fail(c, "auth.passwordPolicy and a default-project passwordPolicyOverrides entry are ambiguous");
    }
    const femu_json_val_t *policy = member(entry, "passwordPolicy");
    if (policy == NULL) return cfg_fail(c, "%s is required", policy_path);
    if (!read_auth_pw_policy_obj(c, policy, policy_path, &rows[i].policy)) return false;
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
    if (!femu_config_u64_within(val, 1U, UINT32_MAX)) return cfg_fail(c, "auth.totp.periodSeconds is too large");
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
  if (!femu_config_duration_shape(s.ptr, body_len, &dot)) {
    return cfg_fail(c, "%s must use a decimal protobuf duration such as 86400s", path);
  }
  size_t sec_len = dot;
  size_t frac_len = dot < body_len ? (body_len - dot - 1U) : 0U;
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

/* `auth.quota.signUpQuotaConfig`: a decimal int64 as text, a start time and a duration, all required. */
static bool read_auth_quota(cfg_ctx_t *c, const femu_json_val_t *auth) {
  static const char *const keys[] = {"signUpQuotaConfig"};
  static const char *const config_keys[] = {"quota", "startTime", "quotaDuration"};
  static const char at[] = "auth.quota.signUpQuotaConfig.";
  static const char quota_rule[] = "must be a non-negative decimal int64 string";
  static const char start_rule[] = "must be an RFC3339 string";
  femu_profile_t *p = &c->cfg->profile;
  const femu_json_val_t *quota, *config, *value, *start;
  if (!READ_SETTINGS(c, auth, "auth.", CFG_OBJECT("quota", keys, &quota))) return false;
  if (quota == NULL) return true;
  p->auth_signup_quota_explicit = true;
  if (!READ_SETTINGS(c, quota, "auth.quota.",
                     {.name = "signUpQuotaConfig", .type = CFG_VALUE, .want = FEMU_JSON_OBJECT, .null_absent = true,
                      .wrong = "must be an object or null", .keys = config_keys, .key_count = COUNT_OF(config_keys),
                      .out = &config})) {
    return false;
  }
  if (config == NULL) return true;
  if (!READ_SETTINGS(c, config, at,
                     {.name = "quota", .type = CFG_VALUE, .want = FEMU_JSON_STRING, .wrong = quota_rule, .missing = quota_rule,
                      .out = &value})) {
    return false;
  }
  femu_slice_t text = value->u.str_val;
  if (!femu_svc_decimal_bounded(text.ptr, 0U, text.len, (uint64_t)INT64_MAX, &p->auth_signup_quota_num)) {
    return cfg_fail(c, "%squota %s", at, quota_rule);
  }
  if (!READ_SETTINGS(c, config, at,
                     {.name = "startTime", .type = CFG_VALUE, .want = FEMU_JSON_STRING, .wrong = start_rule, .missing = start_rule,
                      .out = &start})) {
    return false;
  }
  size_t byte = 0U;
  if (femu_parse_rfc3339(start->u.str_val, &p->auth_signup_quota_start, &byte) != FEMU_CLOCK_OK) {
    return cfg_fail(c, "%sstartTime: invalid RFC 3339 timestamp at byte %zu: expected %s", at, byte,
                    femu_rfc3339_expected(start->u.str_val, byte));
  }
  const femu_json_val_t *duration = member(config, "quotaDuration");
  if (duration == NULL) return cfg_fail(c, "%squotaDuration is required", at);
  if (!read_protobuf_duration(c, duration, "auth.quota.signUpQuotaConfig.quotaDuration", &p->auth_signup_quota_duration)) return false;
  p->auth_signup_quota_present = true;
  return auth_copy(c, text, &p->auth_signup_quota_value) || cfg_fail(c, "out of memory");
}

static bool read_auth_quota_simulation(cfg_ctx_t *c, const femu_json_val_t *v, femu_profile_t *p) {
  if (v->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "auth.quotaSimulation must be an object");
  static const char *const k_keys[] = {"mode", "algorithm", "defaultQuotaPerHour", "maxTrackedBuckets"};
  if (!check_known(c, "auth.quotaSimulation", v, k_keys, COUNT_OF(k_keys))) return false;
  uint8_t mode = 0U;
  const femu_json_val_t *jmode = member(v, "mode");
  if (jmode != NULL) {
    if (jmode->kind != FEMU_JSON_STRING) return cfg_fail(c, "auth.quotaSimulation.mode must be a string");
    if (femu_config_same(jmode->u.str_val.ptr, jmode->u.str_val.len, FEMU_WORD("off"))) mode = 0U;
    else if (femu_config_same(jmode->u.str_val.ptr, jmode->u.str_val.len, FEMU_WORD("observe"))) mode = 1U;
    else if (femu_config_same(jmode->u.str_val.ptr, jmode->u.str_val.len, FEMU_WORD("enforce"))) mode = 2U;
    else return cfg_fail(c, "auth.quotaSimulation.mode must be off, observe, or enforce");
  }
  const femu_json_val_t *jalg = member(v, "algorithm");
  if (jalg != NULL) {
    if (jalg->kind != FEMU_JSON_STRING) return cfg_fail(c, "auth.quotaSimulation.algorithm must be a string");
    if (!femu_config_same(jalg->u.str_val.ptr, jalg->u.str_val.len, FEMU_WORD("fixed-window-v1"))) {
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

/* `auth.blockingFunctions`: at most one `{"function": "<name>", "region"?: "<region>"}` (or null for none) per event, and
 * the credentials forwarded to them, which cannot give more than auth.forwardInboundCredentials. */
static bool read_auth_blocking_functions(cfg_ctx_t *c, const femu_json_val_t *auth) {
  static const char *const keys[] = {"triggers", "forwardInboundCredentials"};
  static const char *const event_keys[] = {"beforeCreate", "beforeSignIn"};
  static const char *const trigger_keys[] = {"function", "region"};
  static const char *const forward_keys[] = {"idToken", "accessToken", "refreshToken"};
  static const char at[] = "auth.blockingFunctions.", rule[] = "must be a non-empty string";
  femu_profile_t *p = &c->cfg->profile;
  const femu_json_val_t *blocking, *triggers, *forward;
  bool id = false, access = false, refresh = false;
  if (!READ_SETTINGS(c, auth, "auth.", CFG_OBJECT("blockingFunctions", keys, &blocking))) return false;
  if (blocking == NULL) return true;
  if (!READ_SETTINGS(c, blocking, at, CFG_OBJECT("triggers", event_keys, &triggers))) return false;
  p->auth_blocking_functions_configured = true;
  p->auth_blocking_triggers_present = triggers != NULL;
  struct {
    bool *present;
    femu_slice_t *function, *region;
  } const events[] = {{&p->auth_blocking_before_create_present, &p->auth_blocking_before_create_function,
                       &p->auth_blocking_before_create_region},
                      {&p->auth_blocking_before_sign_in_present, &p->auth_blocking_before_sign_in_function,
                       &p->auth_blocking_before_sign_in_region}};
  for (size_t i = 0U; i < COUNT_OF(events); i++) {
    const femu_json_val_t *trigger;
    femu_slice_t function, region;
    char prefix[96];
    (void)snprintf(prefix, sizeof(prefix), "%striggers.%s.", at, event_keys[i]);
    if (!READ_SETTINGS(c, triggers, "auth.blockingFunctions.triggers.",
                       {.name = event_keys[i], .type = CFG_VALUE, .want = FEMU_JSON_OBJECT, .null_absent = true,
                        .wrong = "must be an object or null", .keys = trigger_keys, .key_count = COUNT_OF(trigger_keys),
                        .out = &trigger, .given = events[i].present})) {
      return false;
    }
    *events[i].function = *events[i].region = femu_slice_from_bytes(NULL, 0U);
    if (trigger == NULL) continue;
    if (!READ_SETTINGS(c, trigger, prefix, {.name = "function", .type = CFG_TEXT, .wrong = rule, .missing = rule, .out = &function},
                       {.name = "region", .type = CFG_TEXT, .wrong = rule, .out = &region})) {
      return false;
    }
    if (!auth_copy(c, function, events[i].function) || (region.len != 0U && !auth_copy(c, region, events[i].region))) {
      return cfg_fail(c, "%striggers.%s: out of memory", at, event_keys[i]);
    }
  }
  if (!READ_SETTINGS(c, blocking, at, CFG_OBJECT("forwardInboundCredentials", forward_keys, &forward)) ||
      !READ_SETTINGS(c, forward, "auth.blockingFunctions.forwardInboundCredentials.", CFG_BOOL("idToken", &id),
                     CFG_BOOL("accessToken", &access), CFG_BOOL("refreshToken", &refresh))) {
    return false;
  }
  if (!femu_auth_blocking_forward_ok((uint8_t)p->auth_forward_inbound_credentials, (uint8_t)id, (uint8_t)access, (uint8_t)refresh)) {
    return cfg_fail(c, "auth.blockingFunctions.forwardInboundCredentials cannot enable a token while "
                       "auth.forwardInboundCredentials is false");
  }
  p->auth_blocking_forward_present = forward != NULL;
  p->auth_blocking_forward_id_token = id;
  p->auth_blocking_forward_access_token = access;
  p->auth_blocking_forward_refresh_token = refresh;
  return true;
}

/* The `auth` section, in the reference's order: the first setting that is wrong is the one reported. */
static bool read_auth(cfg_ctx_t *c, const femu_json_val_t *root) {
  static const char at[] = "auth.";
  femu_profile_t *p = &c->cfg->profile;
  bool strict = p->kind == FEMU_PROFILE_STRICT;
  const femu_json_val_t *a, *signers, *idp, *mt;
  if (!READ_SETTINGS(c, root, "", CFG_OBJECT("auth", k_auth_keys, &a))) return false;
  if (a == NULL) return true;
  const femu_json_val_t *api_keys = member(a, "apiKeys"), *providers = member(a, "providers"), *mfa = member(a, "mfa"),
                        *domains = member(a, "authorizedDomains"), *tenants = member(a, "tenants"),
                        *policy = member(a, "passwordPolicy"), *totp = member(a, "totp"), *simulation = member(a, "quotaSimulation"),
                        *config_overrides = member(a, "configOverrides"), *policy_overrides = member(a, "passwordPolicyOverrides");
  if (!READ_SETTINGS(c, a, at,
                     {.name = "idTokenSigning", .type = CFG_SECOND, .words = {"unsigned-emulator", "session-rsa", "session-rsa"},
                      .wrong = "must be a string", .quote_unknown = true, .out = &p->id_token_signing_session_rsa},
                     CFG_BOOL("requireClientApiKey", &p->auth_require_client_api_key)) ||
      (api_keys != NULL && !read_auth_api_keys(c, api_keys)) ||
      !READ_SETTINGS(c, a, at,
                     {.name = "tenantIdFormat", .type = CFG_SECOND, .words = {"readable", "generated", "generated"},
                      .wrong = "must be \"readable\" or \"generated\"", .out = &p->auth_tenant_id_format_generated,
                      .option = CFG_OPTION(FEMU_DEVDEF_AUTH_TENANT_ID_FORMAT)},
                     {.name = "allowUnsignedCustomTokens", .type = CFG_FLAG, .out = &p->auth_allow_unsigned_custom_tokens,
                      .option = CFG_OPTION(FEMU_DEVDEF_AUTH_ALLOW_UNSIGNED_CUSTOM_TOKENS)},
                     CFG_BOOL("allowCrossProjectIdTokens", &p->auth_allow_cross_project_id_tokens),
                     {.name = "allowUnsignedIdTokens", .type = CFG_FLAG, .out = &p->auth_allow_unsigned_id_tokens,
                      .option = CFG_OPTION(FEMU_DEVDEF_AUTH_ALLOW_UNSIGNED_ID_TOKENS)},
                     {.name = "customTokenSigners", .type = CFG_VALUE, .want = FEMU_JSON_OBJECT, .out = &signers}) ||
      (signers != NULL && !read_custom_token_signers(c, signers)) ||
      !READ_SETTINGS(c, a, at, {.name = "idpSigners", .type = CFG_VALUE, .want = FEMU_JSON_OBJECT, .out = &idp}) ||
      (idp != NULL && !read_idp_signers(c, idp)) || !read_idp_assertions(c, a, idp != NULL)) {
    return false;
  }
  femu_arena_t *owned;
  char err[512] = "";
  if (providers != NULL) {
    if ((owned = auth_arena(c)) == NULL) return cfg_fail(c, "auth.providers: out of memory");
    if (!femu_auth_parse_provider_seeds(providers, strict, owned, c->scratch, p, err, sizeof(err))) {
      return cfg_fail(c, "%s", err[0] != '\0' ? err : "auth.providers: invalid");
    }
  }
  if (!READ_SETTINGS(c, a, at, CFG_BOOL("forwardInboundCredentials", &p->auth_forward_inbound_credentials),
                     {.name = "improvedEmailPrivacy", .type = CFG_FLAG, .out = &p->auth_improved_email_privacy,
                      .given = &p->auth_improved_email_privacy_explicit},
                     CFG_BOOL("logActionCodes", &p->auth_log_action_codes)) ||
      !read_auth_project_switches(c, a) || (config_overrides != NULL && !read_auth_config_overrides(c, config_overrides)) ||
      !read_auth_blocking_functions(c, a) || (policy != NULL && !read_auth_password_policy(c, policy, p)) ||
      (policy_overrides != NULL && !read_auth_password_policy_overrides(c, policy_overrides)) ||
      (totp != NULL && !read_auth_totp(c, totp, p)) || !read_auth_quota(c, a) ||
      (simulation != NULL && !read_auth_quota_simulation(c, simulation, p))) {
    return false;
  }
  if (mfa != NULL && mfa->kind != FEMU_JSON_NULL && !femu_auth_parse_mfa_seed(mfa, p, err, sizeof(err))) {
    return cfg_fail(c, "auth.mfa: %s", err);
  }
  if (domains != NULL && domains->kind != FEMU_JSON_NULL) {
    if ((owned = auth_arena(c)) == NULL) return cfg_fail(c, "auth.authorizedDomains: out of memory");
    femu_slice_t why = femu_slice_from_bytes(NULL, 0U);
    p->auth_authorized_domains_present = true;
    if (!femu_auth_parse_authorized_domains_seed(domains, strict, owned, c->scratch, &p->auth_authorized_domains,
                                                 &p->auth_authorized_domain_count, &why)) {
      return cfg_fail_text(c, "auth.authorizedDomains: ", why.len > 0U ? why : femu_slice_from_cstr("out of memory"), "");
    }
  }
  if (!READ_SETTINGS(c, a, at, {.name = "multiTenant", .type = CFG_VALUE, .want = FEMU_JSON_OBJECT, .null_absent = true, .out = &mt})) {
    return false;
  }
  /* Members come in key order, so the first one that is wrong is the one reported. */
  for (size_t i = 0U; mt != NULL && i < mt->u.object_val.count; i++) {
    femu_slice_t key = mt->u.object_val.members[i].key;
    if (!femu_config_same(key.ptr, key.len, FEMU_WORD("allowTenants"))) {
      char *quoted = femu_services_debug_string(key);
      if (quoted == NULL) return cfg_fail(c, "out of memory");
      (void)cfg_fail_text(c, "auth.multiTenant: unknown key ", femu_slice_from_cstr(quoted), "");
      free(quoted);
      return false;
    }
    if (!READ_SETTINGS(c, mt, "auth.multiTenant.",
                       {.name = "allowTenants", .type = CFG_TRISTATE, .out = &p->auth_allow_tenants_configured,
                        .option = CFG_OPTION(FEMU_DEVDEF_AUTH_MULTI_TENANT_ALLOW_TENANTS)})) {
      return false;
    }
  }
  if (tenants != NULL && tenants->kind != FEMU_JSON_NULL) {
    if ((owned = auth_arena(c)) == NULL) return cfg_fail(c, "auth.tenants: out of memory");
    err[0] = '\0';
    if (!femu_auth_parse_tenant_seeds(tenants, p, owned, c->scratch, &p->auth_tenant_seeds, &p->auth_tenant_seed_count, err,
                                      sizeof(err))) {
      return cfg_fail(c, "%s", err[0] != '\0' ? err : "auth.tenants: invalid");
    }
  }
  static const char *const k_read[] = {"improvedEmailPrivacy", "idTokenSigning", "requireClientApiKey", "apiKeys",
                                       "tenantIdFormat", "allowUnsignedCustomTokens", "allowUnsignedIdTokens",
                                       "allowCrossProjectIdTokens", "customTokenSigners", "idpSigners", "idpAssertions", "providers", "signIn",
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
    if (!femu_config_same(signing->u.str_val.ptr, signing->u.str_val.len, FEMU_WORD("instance-rsa"))) {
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
  if (!femu_config_u64_within(apps->u.array_val.count, 0U, FEMU_APPCHECK_MAX_APPS)) {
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
  static const char *const keys[] = {"auth", "firestore", "storage", "database"};
  const femu_json_member_t *disabled = NULL;
  for (size_t i = 0U; i < services->u.object_val.count; ++i) {
    const femu_json_member_t *entry = &services->u.object_val.members[i];
    femu_slice_t key = entry->key;
    bool known = key_in(key, keys, COUNT_OF(keys));
    femu_appcheck_mode_t mode = FEMU_APPCHECK_MODE_OFF;
    bool valid = entry->value->kind == FEMU_JSON_STRING && entry->value->u.str_val.len != 0U &&
                 femu_appcheck_parse_mode(entry->value->u.str_val.ptr, entry->value->u.str_val.len, &mode);
    if (femu_slice_eq(key, femu_slice_from_cstr("database"))) {
      if (!valid && entry->value->kind != FEMU_JSON_STRING) return cfg_fail(c, "appCheck.services.database must be off, metrics or enforced");
      femu_slice_t text = entry->value->u.str_val;
      mode = (femu_appcheck_mode_t)femu_database_mode(femu_slice_eq(text, femu_slice_from_cstr("off")),
                                            femu_slice_eq(text, femu_slice_from_cstr("metrics")),
                                            femu_slice_eq(text, femu_slice_from_cstr("enforced")));
      if ((unsigned)mode >= 3U) return cfg_fail(c, "appCheck.services.database must be off, metrics or enforced");
      valid = true;
    }
    uint32_t problem = femu_appcheck_service_problem(known, valid, enabled, mode == FEMU_APPCHECK_MODE_OFF, disabled != NULL);
    if (problem == 1U)
      return cfg_fail_text(c, "unknown config key appCheck.services.", key,
                           " (supported: auth, firestore, storage, database; callable Functions enforce per function; "
                           "limited-use token replay protection is supported)");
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
  if (femu_appcheck_embedded_project_number(entry->app, &embedded) && !femu_config_same(embedded.ptr, embedded.len, entry->number.ptr, entry->number.len)) {
    return "the project number embedded in the app ID does not match projectNumber";
  }
  if (digests > FEMU_APPCHECK_MAX_DEBUG_TOKENS_PER_APP) {
    return "at most 128 debug-token digests may be registered per app";
  }
  bool duplicate = false, number_conflict = false, project_conflict = false, reused = false;
  for (size_t i = 0U; i < index; ++i) {
    bool project = femu_config_same(bindings[i].project.ptr, bindings[i].project.len, entry->project.ptr, entry->project.len);
    bool number = femu_config_same(bindings[i].number.ptr, bindings[i].number.len, entry->number.ptr, entry->number.len);
    bool app = femu_config_same(bindings[i].app.ptr, bindings[i].app.len, entry->app.ptr, entry->app.len);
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
  if (apps == NULL || !femu_config_u64_within(apps->u.array_val.count, 1U, SIZE_MAX)) return true;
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
    if (dt->kind == FEMU_JSON_STRING && femu_config_same(dt->u.str_val.ptr, dt->u.str_val.len, FEMU_WORD("any"))) {
      tokens = FEMU_APPCHECK_DEBUG_TOKENS_ANY;
    } else if (!(dt->kind == FEMU_JSON_STRING && femu_config_same(dt->u.str_val.ptr, dt->u.str_val.len, FEMU_WORD("registered")))) {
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
  if (femu_config_same(v->u.str_val.ptr, v->u.str_val.len, (const uint8_t *)(first), strlen(first))) return 0U;
  return femu_config_same(v->u.str_val.ptr, v->u.str_val.len, (const uint8_t *)(second), strlen(second)) ? 1U : 2U;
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

/* `eventarc`: the authentication mode, and the credentials it accepts (`{"<sha256>": {"scopes": [...]}}`), which select
 * the production mode in the strict profile unless it is written otherwise (femu_config_eventarc_credentials). */
static bool read_eventarc(cfg_ctx_t *c, const femu_json_val_t *root) {
  static const char invalid[] =
      "eventarc.oauthCredentials must map lowercase SHA-256 digests to objects containing unique nonempty string scopes";
  femu_profile_t *p = &c->cfg->profile;
  const femu_json_val_t *section = member(root, "eventarc");
  if (section == NULL) return true;
  if (section->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "%s", invalid);
  bool given;
  if (!check_known(c, "eventarc", section, k_eventarc_keys, COUNT_OF(k_eventarc_keys)) ||
      !READ_SETTINGS(c, section, "eventarc.",
                     {.name = "authentication", .type = CFG_SECOND, .words = {"permissive", "production", "production"},
                      .strict_from = 1U, .wrong = "must be \"permissive\" or \"production\"",
                      .out = &p->eventarc_authentication_production, .given = &given,
                      .option = CFG_OPTION(FEMU_DEVDEF_EVENTARC_AUTHENTICATION)})) {
    return false;
  }
  const femu_json_val_t *catalog = member(section, "oauthCredentials");
  if (catalog == NULL) return true;
  uint8_t effect = femu_config_eventarc_credentials(p->kind == FEMU_PROFILE_STRICT, given, p->eventarc_authentication_production);
  if (effect == 1U) return cfg_fail(c, "eventarc.oauthCredentials requires eventarc.authentication \"production\"");
  if (effect == 2U) p->eventarc_from_credentials = p->eventarc_authentication_production = true;
  if (catalog->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "%s", invalid);
  size_t count = catalog->u.object_val.count;
  femu_eventarc_oauth_cred_t *creds = NULL;
  if (count > 0U && (creds = (femu_eventarc_oauth_cred_t *)auth_rows(c, count, sizeof(*creds))) == NULL) return false;
  for (size_t i = 0U; i < count; ++i) {
    femu_slice_t key = catalog->u.object_val.members[i].key;
    const femu_json_val_t *v = catalog->u.object_val.members[i].value, *scopes = member(v, "scopes");
    if (!femu_config_digest32(key.ptr, key.len, creds[i].digest) || scopes == NULL || v->u.object_val.count != 1U ||
        scopes->kind != FEMU_JSON_ARRAY) {
      return cfg_fail(c, "%s", invalid);
    }
    creds[i].has_cloud_platform = false;
    size_t n = scopes->u.array_val.count;
    if (n == 0U) continue;
    femu_slice_t *names = (femu_slice_t *)femu_arena_alloc(c->scratch, n * sizeof(*names));
    if (names == NULL) return cfg_fail(c, "out of memory");
    for (size_t j = 0U; j < n; ++j) {
      const femu_json_val_t *scope = &scopes->u.array_val.items[j];
      if (scope->kind != FEMU_JSON_STRING || scope->u.str_val.len == 0U) return cfg_fail(c, "%s", invalid);
      names[j] = scope->u.str_val;
      if (femu_config_same(names[j].ptr, names[j].len, FEMU_WORD("https://www.googleapis.com/auth/cloud-platform"))) {
        creds[i].has_cloud_platform = true;
      }
    }
    qsort(names, n, sizeof(*names), compare_eventarc_scopes);
    for (size_t j = 1U; j < n; ++j) {
      if (femu_config_same(names[j - 1U].ptr, names[j - 1U].len, names[j].ptr, names[j].len)) return cfg_fail(c, "%s", invalid);
    }
  }
  p->eventarc_oauth_configured = true;
  p->eventarc_oauth_creds = creds;
  p->eventarc_oauth_count = count;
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
    bool number_ok = n->kind == FEMU_JSON_STRING && femu_config_positive_decimal(n->u.str_val.ptr, n->u.str_val.len, 20U);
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
  static const char at[] = "pubsub.";
  femu_config_t *cfg = c->cfg;
  femu_profile_t *p = &cfg->profile;
  const femu_json_val_t *ps = member(root, "pubsub");
  if (ps == NULL) return true;
  if (ps->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "pubsub must be an object, found %s", kind_phrase(ps));
  if (!check_known(c, "pubsub", ps, k_pubsub_keys, COUNT_OF(k_pubsub_keys))) return false;
  const femu_json_val_t *v = member(ps, "authentication");
  if (v != NULL && !read_pubsub_authentication(c, v)) return false;
  uint8_t cache = CFG_ABSENT;
  bool dead_letter_given;
  if (!READ_SETTINGS(c, ps, at,
                     {.name = "deadLetterAuthorization", .type = CFG_SECOND, .words = {"implicit", "iam", "iam"}, .strict_from = 1U,
                      .wrong = "must be \"implicit\" or \"iam\"", .out = &p->pubsub_dead_letter_iam, .given = &dead_letter_given,
                      .option = CFG_OPTION(FEMU_DEVDEF_PUBSUB_DEAD_LETTER_AUTHORIZATION)},
                     {.name = "restNegativeCache", .type = CFG_WORD, .words = {"off", "production", "production"}, .strict_from = 1U,
                      .wrong = "must be \"off\" or \"production\"", .out = &cache})) {
    return false;
  }
  if (cache != CFG_ABSENT) cfg->pubsub_rest_negative_cache_production = p->pubsub_rest_negative_cache = cache == 1U;
  v = member(ps, "projectNumbers");
  if (v != NULL) {
    if (!read_pubsub_project_numbers(c, v)) return false;
    /* The numbers only name the service agent a grant is for, so naming one asks for production's rule unless
     * the key above says otherwise. */
    if (!dead_letter_given && p->kind == FEMU_PROFILE_STRICT && cfg->pubsub_project_number_count > 0U) {
      p->pubsub_dead_letter_iam = p->pubsub_dead_letter_from_project_numbers = true;
    }
  }
  v = member(ps, "pushMinimumRedeliveryIntervalMillis");
  if (v != NULL) {
    bool whole = v->kind == FEMU_JSON_INT64; /* a number past INT64 is reported as no integer, not as too large */
    int64_t millis = whole ? v->u.int64_val : 0;
    uint32_t issue = femu_config_number_issue(whole, false, millis < 0, millis < 0 ? 0U : (uint64_t)millis, 0U,
                                              FEMU_CONFIG_PUBSUB_PUSH_REDELIVERY_MAX_MILLIS);
    if (issue == FEMU_CONFIG_NUMBER_HIGH) {
      return cfg_fail(c, "pubsub.pushMinimumRedeliveryIntervalMillis must not exceed %d",
                      FEMU_CONFIG_PUBSUB_PUSH_REDELIVERY_MAX_MILLIS);
    }
    if (issue != FEMU_CONFIG_NUMBER_OK) {
      return cfg_fail(c, "pubsub.pushMinimumRedeliveryIntervalMillis must be a non-negative integer");
    }
    cfg->pubsub_push_minimum_redelivery_interval_millis = millis;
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
    if (!femu_config_same(key.ptr, key.len, FEMU_WORD("defaultAccess"))) {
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
  uint8_t issue = femu_config_text_issue(v->u.str_val.ptr, v->u.str_val.len, sizeof(c->cfg->firebase_json), false);
  if (issue == 1U) return cfg_fail(c, "firebaseJson must not be empty");
  if (issue == 2U) return cfg_fail(c, "firebaseJson is longer than %zu bytes", sizeof(c->cfg->firebase_json) - 1U);
  if (issue == 3U) return cfg_fail(c, "firebaseJson must not contain NUL bytes");
  memcpy(c->cfg->firebase_json, v->u.str_val.ptr, v->u.str_val.len);
  c->cfg->firebase_json[v->u.str_val.len] = '\0';
  return true;
}

#define FEMU_SCHEMA_PREFIX "https://raw.githubusercontent.com/fireemu/fireemu/"
#define FEMU_SCHEMA_SUFFIX "/spec/config/fireemu.schema.json"
#define FEMU_SCHEMA_MAIN FEMU_SCHEMA_PREFIX "main" FEMU_SCHEMA_SUFFIX

static bool config_accepts_schema(femu_slice_t url) {
  if (femu_config_same(url.ptr, url.len, FEMU_WORD(FEMU_SCHEMA_MAIN)) ||
      femu_config_same(url.ptr, url.len, FEMU_WORD("https://fireemu.dev" FEMU_SCHEMA_SUFFIX))) return true;
  const size_t prefix = sizeof(FEMU_SCHEMA_PREFIX) - 1U;
  const size_t suffix = sizeof(FEMU_SCHEMA_SUFFIX) - 1U;
  if (url.len <= prefix + suffix || memcmp(url.ptr, FEMU_SCHEMA_PREFIX, prefix) != 0 ||
      memcmp(url.ptr + url.len - suffix, FEMU_SCHEMA_SUFFIX, suffix) != 0 ||
      url.ptr[prefix] != 'v') return false;
  return femu_config_release_number(url.ptr + prefix + 1U, url.len - prefix - suffix - 1U);
}

_Static_assert(FEMU_HOST_PARSE_ERR_SYNTAX == 1 && FEMU_HOST_PARSE_ERR_IP == 2, "femu_config_item_refusal issues");

static bool read_network(cfg_ctx_t *c, const femu_json_val_t *root) {
  const femu_json_val_t *net, *ah;
  bool beyond = false, given;
  if (!READ_SETTINGS(c, root, "", CFG_OBJECT("network", k_network_keys, &net))) return false;
  if (!READ_SETTINGS(c, net, "network.", {.name = "allowNonLoopbackHosts", .type = CFG_FLAG, .out = &beyond, .given = &given},
                     {.name = "allowedHosts", .type = CFG_VALUE, .want = FEMU_JSON_ARRAY, .wrong = "must be an array of strings",
                      .out = &ah})) {
    return false;
  }
  if (given) c->cfg->allow_non_loopback_hosts = c->cfg->host_policy.single_label = beyond;
  if (ah != NULL) {
    c->cfg->host_policy.count = 0U;
    for (size_t i = 0U; i < ah->u.array_val.count; i++) {
      const femu_json_val_t *item = &ah->u.array_val.items[i];
      bool text = item->kind == FEMU_JSON_STRING;
      femu_host_entry_t entry;
      femu_host_parse_err_t perr = text ? femu_host_parse_entry(item->u.str_val.ptr, item->u.str_val.len, &entry)
                                        : FEMU_HOST_PARSE_OK;
      uint8_t refusal = femu_config_item_refusal(text, (uint32_t)perr);
      if (refusal == 1U) return cfg_fail(c, "network.allowedHosts[%zu] must be a string", i);
      if (refusal != 0U) {
        char quoted[160];
        debug_quote(item->u.str_val, quoted, sizeof(quoted));
        if (refusal == 3U) {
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

static bool validate_document(cfg_ctx_t *c, const femu_json_val_t *root, femu_arena_t *arena,
                              const toml_node_t *toml_version) {
  if (root->kind != FEMU_JSON_OBJECT) return cfg_fail(c, "config must be a JSON object");
  c->scratch = arena;
  static const char *const sections[] = {"emulators", "firestore", "functions", "database", "hosting", "storage",
                                         "auth", "dataconnect", "extensions"};
  bool firebase_section = false;
  for (size_t i = 0U; i < root->u.object_val.count; i++) {
    femu_slice_t key = root->u.object_val.members[i].key;
    bool firebase_key = key_in(key, sections, COUNT_OF(sections));
    firebase_section |= firebase_key;
    if (!key_in(key, k_top_level, COUNT_OF(k_top_level))) {
      char quoted[160];
      debug_quote(key, quoted, sizeof(quoted));
      if (firebase_key)
        return cfg_fail(c, "unknown config key %s (hint: if this is a firebase.json file, pass --firebase-json instead of --config)", quoted);
      return cfg_fail(c, "unknown config key %s", quoted);
    }
  }
  const femu_json_val_t *schema = member(root, "$schema");
  if (schema != NULL && (schema->kind != FEMU_JSON_STRING || !config_accepts_schema(schema->u.str_val))) {
    return cfg_fail(c, "$schema must be the schema location of a release such as \"" FEMU_SCHEMA_MAIN "\"");
  }
  if (!read_firebase_json_reference(c, root)) return false;
  if (toml_version) {
    if (toml_version->value_kind != TOML_V_INTEGER || toml_version->as.integer != 1)
      return cfg_fail(c, "schemaVersion must be 1");
  } else {
    const femu_json_val_t *version = member(root, "schemaVersion");
    if (!version && firebase_section)
      return cfg_fail(c, "schemaVersion must be 1 (hint: if this is a firebase.json file, pass --firebase-json instead of --config)");
    if (!version || version->kind != FEMU_JSON_INT64 || !femu_config_i64_within(version->u.int64_val, 1, 1))
      return cfg_fail(c, "schemaVersion must be 1");
  }
  if (!read_profile(c, root)) return false;
  if (!read_limits(c, root)) return false;
  const femu_json_val_t *bind = member(root, "bind");
  if (bind) {
    if (bind->kind != FEMU_JSON_STRING) return cfg_fail(c, "bind must be a string, found %s", kind_phrase(bind));
    if (!femu_config_loopback_bind(bind->u.str_val.ptr, bind->u.str_val.len)) {
      char quoted[160];
      debug_quote(bind->u.str_val, quoted, sizeof(quoted));
      return cfg_fail(c, "bind %s: only loopback hosts are accepted (127.0.0.1, localhost, ::1); fireemu serves without a credential on loopback, so a routable host such as 0.0.0.0 or :: is refused rather than exposing the suite to the network", quoted);
    }
  }
  if (!read_network(c, root)) return false;
  if (!read_firestore(c, root) || !read_projects(c, root)) return false;
  if (!read_daemon(c, root) || !read_rules(c, root) || !read_storage(c, root) || !read_functions(c, root) ||
      !read_events(c, root)) return false;
  if (!read_eventarc(c, root)) return false;
  if (!read_pubsub(c, root) || !read_database(c, root) || !read_scheduler(c, root)) return false;
  if (!read_hosting(c, root)) return false;
  for (size_t i = 0U; i < COUNT_OF(k_sections_after_database); i++) {
    if (!read_unimplemented_section(c, root, &k_sections_after_database[i])) return false;
  }
  if (!read_remote_config(c, root) || !read_auth(c, root) || !read_appcheck(c, root, arena)) return false;
  if (!read_schema_numbers(c, root)) return false;
  /* Only explicit edition/catalog pairs constrain each other. */
  if (member(member(root, "firestore"), "edition")) {
    /* The readers above copy texts into C strings, which end at a NUL. They refuse one where they judge the text, in their own
   * words; this refuses it in every other setting, so no configuration with a shortened text is ever in force. */
  char nul_path[256];
  if (femu_config_nul_at(root, nul_path, sizeof(nul_path), 0U)) return cfg_fail(c, "%s must not contain U+0000", nul_path);
  const femu_json_val_t *limits = member(root, "limits");
    const femu_json_val_t *catalog = member(limits, "catalog"), *query = member(limits, "queryCatalog");
    bool enterprise = c->cfg->profile.firestore_enterprise;
    if (catalog && !config_catalog_id(catalog->u.str_val, enterprise ? "firestore-enterprise-native-" : "firestore-standard-"))
      return cfg_fail(c, "limits.catalog \"%.*s\" does not belong to firestore.edition \"%s\"",
                      (int)catalog->u.str_val.len, (const char *)catalog->u.str_val.ptr, enterprise ? "enterprise" : "standard");
    uint8_t refusal = femu_config_edition_query_refusal(enterprise, query != NULL, query && query->kind == FEMU_JSON_NULL,
                                                        query && query->kind == FEMU_JSON_STRING);
    if (refusal == 1U)
      return cfg_fail(c, "firestore.edition \"standard\" needs a limits.queryCatalog; remove the key to leave it unset");
    if (refusal == 2U)
      return cfg_fail(c, "firestore.edition \"enterprise\" cannot use the Standard query catalog \"%.*s\"; use null",
                      (int)query->u.str_val.len, (const char *)query->u.str_val.ptr);
  }
  /* The readers above copy texts into C strings, which end at a NUL. They refuse one where they judge the text, in their own
   * words; this refuses it in every other setting, so no configuration with a shortened text is ever in force. */
  char nul_path[256];
  if (femu_config_nul_at(root, nul_path, sizeof(nul_path), 0U)) return cfg_fail(c, "%s must not contain U+0000", nul_path);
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

static bool read_document(cfg_ctx_t *c, const femu_json_val_t *root, femu_arena_t *arena,
                          const toml_node_t *toml_version) {
  if (c->note == NULL) return validate_document(c, root, arena, toml_version);
  femu_ps_buf_t pending;
  femu_ps_buf_init(&pending);
  cfg_ctx_t staged = *c;
  staged.note = collect_note;
  staged.note_ctx = &pending;
  bool valid = validate_document(&staged, root, arena, toml_version);
  return finish_notes(c, &pending, valid);
}

/* Free an arena the configuration owns and forget it. */
static void config_free_arena(femu_arena_t **arena) {
  if (*arena == NULL) return;
  femu_arena_destroy(*arena);
  free(*arena);
  *arena = NULL;
}

/* Free the NULL-terminated runner command and forget it. */
static void config_free_runner(char ***command) {
  if (*command == NULL) return;
  for (size_t i = 0U; (*command)[i] != NULL; i++) free((*command)[i]);
  free(*command);
  *command = NULL;
}

void femu_config_destroy(femu_config_t *cfg) {
  config_free_runner(&cfg->functions_runner);
  free(cfg->appcheck_json);
  cfg->appcheck_json = NULL;
  femu_storage_settings_free(cfg->storage_settings);
  cfg->storage_settings = NULL;
  femu_host_policy_destroy(&cfg->host_policy);
  config_free_arena(&cfg->auth_arena);
  config_free_arena(&cfg->pubsub_storage);
  cfg->pubsub_local_bearer_token = NULL;
  cfg->pubsub_project_numbers = NULL;
  cfg->pubsub_project_number_count = 0U;
}

static bool project_toml(femu_slice_t text, const char *label, femu_arena_t *arena, femu_slice_t *out_json,
                         char *err, size_t err_cap, const toml_node_t **version);

static bool config_parse_document(femu_slice_t text, bool is_toml, const char *label, cfg_ctx_t *c,
                                  femu_arena_t *inspection_arena, femu_json_val_t *inspection_root) {
  femu_config_t *out = c->cfg;
  /* The snapshot bridge only needs the syntax tree, without runtime settings. */
  if (out != NULL) {
    memset(out, 0, sizeof(*out));
    femu_profile_init(&out->profile);
    femu_profile_set(&out->profile, FEMU_PROFILE_STRICT);
    femu_profile_set_production_exact(&out->profile, false);
    out->world_threads_auto = true;
    out->ttl_sweep_seconds = 86400;
    out->history_bytes = 1073741824;
    out->require_demo_prefix = true;
    out->pubsub_push_minimum_redelivery_interval_millis = FEMU_CONFIG_PUBSUB_PUSH_REDELIVERY_DEFAULT_MILLIS;
  }
  if (text.len > FEMU_CONFIG_MAX_BYTES) return cfg_fail(c, "config is larger than %u bytes", FEMU_CONFIG_MAX_BYTES);
  if (!is_toml && !femu_config_no_nul(text.ptr, text.len)) return cfg_fail(c, "config holds a NUL byte");
  femu_arena_t scratch;
  femu_arena_t *arena = inspection_arena != NULL ? inspection_arena : &scratch;
  if (inspection_arena == NULL && !femu_arena_init(arena, 65536U)) return cfg_fail(c, "out of memory");
  femu_slice_t json = text;
  const toml_node_t *toml_version = NULL;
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
    ok = project_toml(text, c->detail != NULL ? "" : label, arena, &json, c->err, c->err_cap, &toml_version);
    /* A TOML document with a NUL byte is refused with the TOML reader's own position and words, as the reference
     * reports it. Should the reader ever accept one, the document is still refused here: nothing with a NUL byte is
     * used. */
    if (ok && !femu_config_no_nul(text.ptr, text.len)) ok = cfg_fail(c, "config holds a NUL byte");
  }
  femu_json_val_t root;
  femu_json_parse_opts_t opts = {is_toml ? FEMU_JSON_HARD_MAX_DEPTH : 32U, false};
  /* TOML integer tokens are already normalized to decimal. JSON -0 retains its floating-point kind. */
  if (ok) {
    femu_json_err_t status = femu_json_parse_preserve_number_kinds_ex(json, arena, opts, &root);
    if (is_toml && status == FEMU_JSON_ERR_OOM) ok = cfg_fail(c, "out of memory");
    else if (status != FEMU_JSON_OK) ok = cfg_fail(c, "config does not parse");
  }
  if (ok && is_toml && !toml_version)
    ok = cfg_fail(c, "a TOML configuration must set schemaVersion = 1 (firebase.json is JSON only)");
  if (ok && out != NULL) ok = read_document(c, &root, arena, toml_version);
  if (ok && inspection_root != NULL) *inspection_root = root;
  if (inspection_arena == NULL) femu_arena_destroy(arena);
  if (!ok && out != NULL) femu_config_destroy(out);
  return ok;
}

bool femu_config_parse(femu_slice_t text, bool is_toml, const char *label, femu_config_t *out,
                       femu_config_note_fn_t note, void *note_ctx, char *err, size_t err_cap) {
  cfg_ctx_t c = {out, err, err_cap, note, note_ctx, NULL, false, NULL};
  return config_parse_document(text, is_toml, label, &c, NULL, NULL);
}

static bool config_load_document(const char *path, cfg_ctx_t *c, femu_arena_t *inspection_arena,
                                 femu_json_val_t *inspection_root) {
  if (c->cfg != NULL) {
    memset(c->cfg, 0, sizeof(*c->cfg));
    femu_profile_init(&c->cfg->profile);
  }
  struct stat info;
  FILE *fp = femu_open_regular(path, &info);
  if (fp == NULL) return cfg_fail(c, "cannot read: %s", strerror(errno));
  char *buf = (char *)malloc((size_t)FEMU_CONFIG_MAX_BYTES + 1U);
  if (buf == NULL) {
    fclose(fp);
    return cfg_fail(c, "out of memory");
  }
  size_t n = femu_read_regular(buf, (size_t)FEMU_CONFIG_MAX_BYTES + 1U, fp);
  bool read_failed = ferror(fp) != 0;
  fclose(fp);
  bool ok = read_failed ? cfg_fail(c, "cannot read: I/O error")
                        : config_parse_document(femu_slice_from_bytes((const uint8_t *)buf, n), femu_config_ends_with_toml((const uint8_t *)path, strlen(path)), path,
                                            c, inspection_arena, inspection_root);
  free(buf);
  return ok;
}

bool femu_config_load(const char *path, femu_config_t *out, femu_config_note_fn_t note, void *note_ctx,
                      char *err, size_t err_cap) {
  cfg_ctx_t c = {out, err, err_cap, note, note_ctx, NULL, false, NULL};
  return config_load_document(path, &c, NULL, NULL);
}

bool femu_config_load_for_show(const char *path, femu_config_t *out, femu_arena_t *arena, femu_json_val_t *document,
                               char *err, size_t err_cap) {
  cfg_ctx_t c = {out, err, err_cap, NULL, NULL, NULL, true, NULL};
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
  cfg_ctx_t c = {out, err, sizeof(err), note, note_ctx, &detail, document != NULL, NULL};
  bool ok = input == NULL ? config_load_document(path, &c, arena, document)
                          : config_parse_document(*input, femu_config_ends_with_toml((const uint8_t *)path, strlen(path)), path, &c, arena, document);
  if (!ok) {
    char *label = femu_config_display_path(path);
    const char *message = detail.failed ? "out of memory" : (detail.ptr != NULL ? detail.ptr : err);
    const char *separator = message == err && err[0] == ':' ? "" : ": ";
    femu_diagnostic_line("error: %s%s%s%s", label == NULL ? "" : label, separator, message, hint);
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

/* --- TOML configuration policy --- */

/* Choose the first TOML string style that avoids escapes, as toml_writer does. */
static void toml_path_string(toml_buf_t *out, femu_slice_t key) {
  bool newline = false, control = false, slash = false;
  size_t single = 0, dbl = 0, singles = 0, doubles = 0;
  for (size_t i = 0; i < key.len; i++) {
    uint8_t c = key.ptr[i];
    single = c == '\'' ? single + 1U : 0U;
    dbl = c == '"' ? dbl + 1U : 0U;
    if (single > singles) singles = single;
    if (dbl > doubles) doubles = dbl;
    if (c == '\n') newline = true;
    else if (c == '\\') slash = true;
    else if ((c < 32U && c != '\t') || c == 127U) control = true;
  }
  uint8_t style = femu_config_toml_style(control, slash, newline, singles, doubles);
  bool literal = (style & 1U) != 0U, multi = (style & 2U) != 0U;
  const char *quote = literal ? (multi ? "'''" : "'") : (multi ? "\"\"\"" : "\"");
  tb_puts(out, quote);
  if (newline) tb_puts(out, "\n");
  dbl = 0;
  for (size_t i = 0; i < key.len; i++) {
    uint8_t c = key.ptr[i];
    dbl = c == '"' ? dbl + 1U : 0U;
    static const char *const short_escapes[] = {"\\b", "\\t", "\\f", "\\r"};
    uint8_t how = literal ? 0U : femu_config_toml_escape(c, multi, dbl);
    if (how == 0U) tb_put(out, &c, 1U);
    else if (how == 1U) {
      tb_puts(out, "\\");
      tb_put(out, &c, 1U);
      dbl = 0;
    } else if (how <= 5U) tb_puts(out, short_escapes[how - 2U]);
    else {
      char escape[8];
      (void)snprintf(escape, sizeof(escape), "\\u%04X", (unsigned)c);
      tb_puts(out, escape);
    }
  }
  tb_puts(out, quote);
}

/* Select the greatest key containing a special value, or the last array
 * element containing one. Keep the tree in source order for JSON output. */
static const toml_node_t *toml_special(const toml_node_t *node) {
  if (node->value_kind == TOML_V_DATETIME ||
      (node->value_kind == TOML_V_FLOAT && !isfinite(node->as.floating.number))) return node;
  const toml_node_t *winner = NULL, *selected = NULL;
  for (const toml_node_t *n = node->first; n; n = n->next) {
    const toml_node_t *candidate = toml_special(n);
    if (candidate && (!winner || node->value_kind == TOML_V_ARRAY || femu_slice_cmp(n->key, winner->key) > 0)) {
      winner = n;
      selected = candidate;
    }
  }
  return selected;
}

static bool toml_special_path(const toml_node_t *node, const toml_node_t *target, toml_buf_t *path) {
  if (node == target) return true;
  size_t length = path->len, index = 0;
  for (const toml_node_t *entry = node->first; entry; entry = entry->next, ++index) {
    if (node->value_kind == TOML_V_ARRAY) {
      char suffix[24];
      snprintf(suffix, sizeof(suffix), "[%zu]", index);
      tb_puts(path, suffix);
    } else {
      if (length) tb_puts(path, ".");
      if (femu_config_bare_key(entry->key.ptr, entry->key.len)) tb_put(path, entry->key.ptr, entry->key.len);
      else toml_path_string(path, entry->key);
    }
    if (toml_special_path(entry, target, path)) return true;
    path->len = length;
  }
  return false;
}

static bool toml_special_error(const toml_node_t *root, const toml_node_t *target, char *err, size_t err_cap) {
  if (!err || !err_cap) return false;
  toml_buf_t path = {0};
  bool found = toml_special_path(root, target, &path);
  char *display = found && !path.oom && path.len ? femu_config_display_path(path.buf) : NULL;
  static const char *const forms[] = {"%s: non-finite TOML numbers are not supported",
                                      "%s: TOML datetime values are not supported; use a quoted string"};
  if (!display) snprintf(err, err_cap, "out of memory");
  else snprintf(err, err_cap, forms[target->value_kind == TOML_V_DATETIME], display);
  free(display);
  free(path.buf);
  return false;
}

static bool project_toml(femu_slice_t text, const char *label, femu_arena_t *arena, femu_slice_t *out_json,
                         char *err, size_t err_cap, const toml_node_t **version) {
  femu_toml_result_t result;
  femu_toml_status_t status = femu_toml_parse(text, arena, &result);
  if (status != FEMU_TOML_OK) {
    if (err && err_cap) {
      if (status == FEMU_TOML_OOM) {
        snprintf(err, err_cap, "out of memory");
      } else if (status == FEMU_TOML_INVALID_UTF8) {
        (void)snprintf(err, err_cap, "config is not UTF-8");
      } else {
        const femu_toml_diag_t *d = femu_toml_diagnostic(&result);
        char message[FEMU_TOML_MESSAGE_CAP];
        femu_toml_message(d, message, sizeof(message));
        if (d->unexpected.present)
          (void)snprintf(err, err_cap, "%s:%zu:%zu: %s", label, d->line, d->column, message);
        else
          (void)snprintf(err, err_cap, "%s%s%s", label, *label ? ": " : "", message);
      }
    }
    return false;
  }
  *version = NULL;
  for (const toml_node_t *n = result.root->first; n; n = n->next)
    if (femu_config_same(n->key.ptr, n->key.len, FEMU_WORD("schemaVersion"))) *version = n;
  const toml_node_t *special = toml_special(result.root);
  if (special) {
    if (*version) return toml_special_error(result.root, special, err, err_cap);
    if (err && err_cap) snprintf(err, err_cap, "a TOML configuration must set schemaVersion = 1 (firebase.json is JSON only)");
    return false;
  }
  toml_buf_t json = {0};
  uint8_t *dst = toml_serialize(result.root, &json) ? femu_arena_alloc(arena, json.len + 1U) : NULL;
  if (dst) {
    memcpy(dst, json.buf, json.len + 1U);
    *out_json = femu_slice_from_bytes(dst, json.len);
  } else if (err && err_cap) snprintf(err, err_cap, "out of memory");
  free(json.buf);
  return dst != NULL;
}

bool femu_config_toml_to_json(femu_slice_t text,
                              const char *label,
                              femu_arena_t *arena,
                              femu_slice_t *out_json,
                              char *err,
                              size_t err_cap) {
  const toml_node_t *version;
  return project_toml(text, label, arena, out_json, err, err_cap, &version);
}

#endif /* !C2PULSE */
