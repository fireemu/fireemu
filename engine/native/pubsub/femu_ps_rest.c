/* The rules header defines a spec module, so it comes before every header that defines another (c-with-pal). */
#include "femu_ps_schema.h"
#include "femu_triage_rules.h"
#include "femu_ps_rest_rules.h"
#include "femu_ps_rest.h"
#include "femu_ps_core_rules.h"
#include "femu_google_json.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_clock.h"
#include "femu_json.h"
#include "femu_json_esf.h"
#include "femu_ps_filter.h"
#include "femu_ps_label.h"
#include "femu_ps_name.h"
#include "femu_ps_numbers.h"
#include "femu_ps_pb_delivery.h"
#include "femu_ps_pb_resource.h"
#include "femu_ps_rest_json.h"
#include "femu_ps_rest_scan.h"
#include "femu_ps_parity.h"
#include "femu_ps_rest_text.h"
#include "femu_config_scan.h"
#include "generated/femu_ps_pb_schema.h"
#include "pal.h"

#define REST_JSON_TYPE "application/json; charset=UTF-8"
#define TOPIC_MAX 600U

/* --- One request --- */

/* `RestError`: the HTTP status, the canonical code, the message and optional `details`. */
typedef struct {
  uint16_t status;
  const char *code;
  femu_ps_buf_t message;
  femu_ps_jv_t *details;
} rest_error_t;

typedef struct {
  femu_ps_service_t *svc;
  bool strict;
  femu_ps_reading_t at;
  femu_arena_t arena;
  rest_error_t error;
  bool failed;
  bool oom;
  bool may_wait;
  femu_json_val_t query_mask;
  bool route_missed; /* the failure is that no RPC has this method and path */
  femu_ps_schema_t schema;
  femu_ps_jv_t *result;
} rest_ctx_t;

static bool fail_status(rest_ctx_t *c, uint16_t status, const char *code, const char *message) {
  c->failed = true;
  c->route_missed = false;
  c->error.status = status;
  c->error.code = code;
  femu_ps_buf_free(&c->error.message);
  femu_ps_buf_init(&c->error.message);
  femu_ps_buf_str(&c->error.message, message);
  c->error.details = NULL;
  return false;
}

static bool fail_invalid(rest_ctx_t *c, const char *message) {
  return fail_status(c, 400U, "INVALID_ARGUMENT", message);
}

/* An invalid argument formatted with one `%s`-style slice in the middle. */
static bool fail_invalid3(rest_ctx_t *c, const char *a, femu_slice_t b, const char *d) {
  fail_invalid(c, a);
  femu_ps_buf_slice(&c->error.message, b);
  femu_ps_buf_str(&c->error.message, d);
  return false;
}

static bool fail_not_found(rest_ctx_t *c, const char *message) {
  return fail_status(c, 404U, "NOT_FOUND", message);
}

/* No RPC has this path. */
static bool fail_route(rest_ctx_t *c, const char *message) {
  fail_not_found(c, message);
  c->route_missed = true;
  return false;
}

static bool fail_method(rest_ctx_t *c) {
  fail_status(c, 405U, "METHOD_NOT_ALLOWED", "method is not supported for this Pub/Sub resource");
  c->route_missed = true;
  return false;
}

static bool fail_unimplemented(rest_ctx_t *c, const char *message) {
  return fail_status(c, 501U, "UNIMPLEMENTED", message);
}

static bool fail_oom(rest_ctx_t *c) {
  c->oom = true;
  return fail_status(c, 500U, "INTERNAL", "out of memory");
}

/* `RestError::from_core`: the class decides the status; the message is the wire wording. */
static bool fail_core(rest_ctx_t *c, femu_ps_error_t *err) {
  _Static_assert(FEMU_PS_INVALID_ARGUMENT == 1 && FEMU_PS_NOT_FOUND == 2 && FEMU_PS_ALREADY_EXISTS == 3 &&
                     FEMU_PS_FAILED_PRECONDITION == 4 && FEMU_PS_RESOURCE_EXHAUSTED == 5 && FEMU_PS_UNIMPLEMENTED == 6,
                 "the codes femu_ps_rest_status_of reads");
  if (err->out_of_memory) {
    femu_ps_error_reset(err);
    return fail_oom(c);
  }
  uint16_t status = (uint16_t)femu_ps_rest_status_of((uint32_t)err->code);
  c->failed = true;
  c->route_missed = false;
  c->error.status = status;
  c->error.code = femu_ps_code_name(err->code);
  femu_ps_buf_free(&c->error.message);
  femu_ps_buf_init(&c->error.message);
  femu_ps_pb_wire_error_message(err, &c->error.message);
  c->error.details = NULL;
  if (err->schema_reason) {
    femu_arena_t *a = &c->arena;
    femu_ps_jv_t *details = femu_ps_jv_arr(a), *detail = femu_ps_jv_obj(a);
    bool ok = femu_ps_jv_put(detail, "@type", femu_ps_jv_cstr(a, "type.googleapis.com/google.rpc.ErrorInfo")) &&
              femu_ps_jv_put(detail, "domain", femu_ps_jv_cstr(a, "pubsub.googleapis.com")) &&
              femu_ps_jv_put(detail, "reason", femu_ps_jv_cstr(a, err->schema_reason));
    if (err->position || err->revision_info) {
      femu_ps_jv_t *metadata = femu_ps_jv_obj(a);
      if (err->position) {
        char tag[32], pos[32];
        snprintf(tag, sizeof tag, "%zu", err->tag_position);
        snprintf(pos, sizeof pos, "%zu", err->position);
        ok = ok && femu_ps_jv_put(metadata, "error_type", femu_ps_jv_cstr(a, "UNKNOWN_FIELD")) &&
             femu_ps_jv_put(metadata, "position", femu_ps_jv_str(a, femu_ps_jv_copy(a, femu_slice_from_cstr(pos)))) &&
             femu_ps_jv_put(metadata, "tag_position", femu_ps_jv_str(a, femu_ps_jv_copy(a, femu_slice_from_cstr(tag))));
      }
      if (err->revision_info)
        ok = ok && femu_ps_jv_put(metadata, "message", femu_ps_jv_cstr(a, "Message failed schema validation")) &&
             femu_ps_jv_put(metadata, "revisionInfo", femu_ps_jv_str(a, femu_ps_jv_copy(a, femu_slice_from_cstr(err->revision_info))));
      ok = ok && femu_ps_jv_put(detail, "metadata", metadata);
    }
    if (ok && femu_ps_jv_push(details, detail)) c->error.details = details;
  }
  femu_ps_error_reset(err);
  return false;
}

/* `RestError::from_resource_get`: a missing resource names its leaf. */
static bool fail_resource_get(rest_ctx_t *c, femu_ps_error_t *err, femu_slice_t leaf) {
  if (err->code != FEMU_PS_NOT_FOUND) return fail_core(c, err);
  femu_ps_error_reset(err);
  fail_not_found(c, "Resource not found (resource=");
  femu_ps_buf_slice(&c->error.message, leaf);
  femu_ps_buf_str(&c->error.message, ").");
  return false;
}

static bool slice_eq(femu_slice_t a, femu_slice_t b) { return femu_ps_text_equals(a.ptr, a.len, b.ptr, b.len); }

static bool cstr_eq(femu_slice_t s, const char *c) { return slice_eq(s, femu_slice_from_cstr(c)); }

static uint8_t http_method(femu_slice_t method) {
  static const char *const k_methods[] = {"GET", "POST", "PUT", "PATCH", "DELETE"};
  _Static_assert(FEMU_PS_HTTP_GET == 1 && FEMU_PS_HTTP_DELETE == 5, "the order of k_methods");
  for (size_t i = 0U; i < sizeof(k_methods) / sizeof(k_methods[0]); i++) {
    if (femu_ps_text_equals(method.ptr, method.len, (const uint8_t *)k_methods[i], strlen(k_methods[i]))) {
      return (uint8_t)(i + 1U);
    }
  }
  return FEMU_PS_HTTP_OTHER;
}

static uint8_t operation_code(femu_slice_t operation) {
  static const char *const k_operations[] = {"publish", "pull", "acknowledge", "modifyAckDeadline", "modifyPushConfig",
                                             "seek", "getIamPolicy", "setIamPolicy"};
  _Static_assert(FEMU_PS_OP_PUBLISH == 1 && FEMU_PS_OP_SET_IAM_POLICY == 8, "the order of k_operations");
  for (size_t i = 0U; i < sizeof(k_operations) / sizeof(k_operations[0]); i++) {
    if (cstr_eq(operation, k_operations[i])) return (uint8_t)(i + 1U);
  }
  return FEMU_PS_OP_OTHER;
}

/* A resource leaf split at its first `:`; `*colon` is the leaf length when there is none. */
static femu_slice_t leaf_operation(femu_slice_t leaf, femu_slice_t *id, size_t *colon) {
  *colon = femu_ps_byte_end(leaf.ptr, leaf.len, 0U, ':');
  *id = femu_slice_from_bytes(leaf.ptr, *colon);
  if (*colon == leaf.len) return femu_slice_from_bytes(NULL, 0U);
  return femu_slice_from_bytes(leaf.ptr + *colon + 1U, leaf.len - *colon - 1U);
}

/* --- JSON input helpers --- */

typedef const femu_json_val_t jval_t;

/* `snake_case_field`: every ASCII upper-case letter becomes `_` and its lower case. */
static femu_slice_t snake_case(femu_arena_t *arena, femu_slice_t field) {
  size_t extra = femu_ps_upper_count(field.ptr, field.len);
  if (extra == 0U) return field;
  uint8_t *out = (uint8_t *)femu_arena_alloc_aligned(arena, field.len + extra, 1U);
  if (out == NULL) return femu_slice_from_bytes(NULL, 0U);
  femu_ps_snake_write(field.ptr, field.len, out, field.len + extra);
  return femu_slice_from_bytes(out, field.len + extra);
}

/* `is_proto_json_name`: each dot segment is wholly `lowerCamelCase` or wholly `snake_case`. */
static bool is_proto_json_name(femu_slice_t name) {
  size_t start = 0U;
  for (;;) {
    size_t end = femu_ps_byte_end(name.ptr, name.len, start, '.');
    if (!femu_ps_json_name_segment(name.ptr, start, end)) return false;
    if (end == name.len) return true;
    start = end + 1U;
  }
}

static jval_t *obj_get(jval_t *obj, femu_slice_t key) {
  if (obj == NULL || obj->kind != FEMU_JSON_OBJECT) return NULL;
  return femu_json_object_get(obj, key);
}

/* `json_field`: the `lowerCamelCase` name, else its `snake_case` spelling. */
static jval_t *jfield(rest_ctx_t *c, jval_t *obj, const char *camel) {
  femu_slice_t name = femu_slice_from_cstr(camel);
  jval_t *v = obj_get(obj, name);
  if (v != NULL) return v;
  if (femu_ps_upper_count(name.ptr, name.len) == 0U) return NULL;
  return obj_get(obj, snake_case(&c->arena, name));
}

static bool is_null(jval_t *v) { return v == NULL || v->kind == FEMU_JSON_NULL; }

/* `reject_duplicate_spellings`: two keys of one object that name the same protobuf field. */
static bool reject_duplicates(rest_ctx_t *c, const char *resource, jval_t *obj) {
  size_t n = obj->u.object_val.count;
  for (size_t i = 0U; i < n; i++) {
    femu_slice_t ki = obj->u.object_val.members[i].key;
    femu_slice_t si = snake_case(&c->arena, ki);
    if (ki.len && !si.ptr) return fail_oom(c);
    for (size_t j = 0U; j < i; j++) {
      femu_slice_t kj = obj->u.object_val.members[j].key;
      if (!femu_ps_snake_equals(kj.ptr, kj.len, si.ptr, si.len)) continue;
      fail_invalid(c, resource);
      femu_ps_buf_str(&c->error.message, " names the same field twice: ");
      femu_ps_buf_slice(&c->error.message, kj);
      femu_ps_buf_str(&c->error.message, " and ");
      femu_ps_buf_slice(&c->error.message, ki);
      return false;
    }
  }
  return true;
}

static bool fail_unknown_nested_field(rest_ctx_t *c, femu_slice_t name, const char *parent) {
  femu_slice_t text = femu_google_description(&c->arena, FEMU_GOOGLE_UNKNOWN, femu_slice_from_cstr(parent),
                                               (femu_slice_t){0}, FEMU_GOOGLE_RAW, name);
  if (!text.ptr) return fail_oom(c);
  fail_invalid(c, "");
  femu_ps_buf_bytes(&c->error.message, text.ptr, text.len);
  femu_ps_jv_t *details = femu_ps_jv_arr(&c->arena);
  femu_ps_jv_t *detail = femu_ps_jv_obj(&c->arena);
  femu_ps_jv_t *violations = femu_ps_jv_arr(&c->arena);
  femu_ps_jv_t *violation = femu_ps_jv_obj(&c->arena);
  if (!femu_ps_jv_put(detail, "@type", femu_ps_jv_cstr(&c->arena, "type.googleapis.com/google.rpc.BadRequest")) ||
      (parent && !femu_ps_jv_put(violation, "field", femu_ps_jv_cstr(&c->arena, parent))) ||
      !femu_ps_jv_put(violation, "description", femu_ps_jv_str(&c->arena, text)) ||
      !femu_ps_jv_push(violations, violation) || !femu_ps_jv_put(detail, "fieldViolations", violations) ||
      !femu_ps_jv_push(details, detail)) {
    return fail_oom(c);
  }
  c->error.details = details;
  return false;
}

static bool fail_unknown_field(rest_ctx_t *c, femu_slice_t name) {
  return fail_unknown_nested_field(c, name, NULL);
}

/* `string_field`: a non-empty string. */
static bool string_field(rest_ctx_t *c, jval_t *body, const char *name, femu_slice_t *out) {
  jval_t *v = jfield(c, body, name);
  if (v == NULL || v->kind != FEMU_JSON_STRING || v->u.str_val.len == 0U) {
    fail_invalid(c, name);
    femu_ps_buf_str(&c->error.message, " must be a non-empty string");
    return false;
  }
  *out = v->u.str_val;
  return true;
}

/* `string_array`. */
static bool string_array(rest_ctx_t *c, jval_t *body, const char *name, femu_slice_t **out, size_t *count) {
  jval_t *v = jfield(c, body, name);
  if (v == NULL || v->kind != FEMU_JSON_ARRAY) {
    fail_invalid(c, name);
    femu_ps_buf_str(&c->error.message, " must be an array");
    return false;
  }
  size_t n = v->u.array_val.count;
  femu_slice_t *items = (femu_slice_t *)femu_arena_calloc(&c->arena, (size_t)femu_ps_slots_nonzero(n), sizeof(femu_slice_t));
  if (items == NULL) return fail_oom(c);
  for (size_t i = 0U; i < n; i++) {
    jval_t *item = &v->u.array_val.items[i];
    if (item->kind != FEMU_JSON_STRING) {
      fail_invalid(c, name);
      femu_ps_buf_str(&c->error.message, " must contain strings");
      return false;
    }
    items[i] = item->u.str_val;
  }
  *out = items;
  *count = n;
  return true;
}

/* `object_strings`: an absent field is the empty map; the pairs come in key order. */
static bool object_strings(rest_ctx_t *c, jval_t *body, const char *name, femu_ps_attr_t **out, size_t *count) {
  *out = NULL;
  *count = 0U;
  jval_t *v = jfield(c, body, name);
  if (is_null(v)) return true;
  if (v->kind != FEMU_JSON_OBJECT) {
    fail_invalid(c, name);
    femu_ps_buf_str(&c->error.message, " must be an object");
    return false;
  }
  size_t n = v->u.object_val.count;
  femu_ps_attr_t *attrs = (femu_ps_attr_t *)femu_arena_calloc(&c->arena, (size_t)femu_ps_slots_nonzero(n), sizeof(femu_ps_attr_t));
  if (attrs == NULL) return fail_oom(c);
  for (size_t i = 0U; i < n; i++) {
    const femu_json_member_t *m = &v->u.object_val.members[i];
    if (m->value->kind != FEMU_JSON_STRING) {
      fail_invalid(c, name);
      femu_ps_buf_str(&c->error.message, " values must be strings");
      return false;
    }
    attrs[i].key = m->key;
    attrs[i].value = m->value->u.str_val;
  }
  *out = attrs;
  *count = n;
  return true;
}

static bool femu_ps_rest_unsigned_fits(uint64_t number, uint64_t limit)
  _ensures(return == (number <= limit))
{
  return number <= limit;
}

/* A JSON number as a non-negative integer: an unsigned one as it is, a signed one when not negative. */
static bool femu_ps_rest_natural(bool is_unsigned, uint64_t unsigned_value, bool is_signed, int64_t signed_value,
                                 _out uint64_t *number)
  _ensures(return == (is_unsigned || (is_signed && signed_value >= 0)))
  _ensures(is_unsigned ==> *number == unsigned_value)
  _ensures((!is_unsigned && is_signed && signed_value >= 0) ==> *number == signed_value)
  _ensures(!return ==> *number == 0)
{
  *number = 0U;
  if (is_unsigned) {
    *number = unsigned_value;
    return true;
  }
  if (!is_signed || signed_value < 0) return false;
  *number = (uint64_t)signed_value;
  return true;
}

/* The ack deadline a subscription gets: the requested seconds, or the default when none or zero was asked for. */
static uint32_t femu_ps_rest_ack_seconds(uint32_t seconds)
  _ensures(return == (seconds == 0 ? 10 : seconds))
{
  return seconds == 0U ? 10U : seconds;
}

/* Preserve serde_json's integer kind check before narrowing to the caller's unsigned width. */
static bool parse_unsigned(rest_ctx_t *c, const jval_t *v, uint64_t limit, uint64_t *out) {
  uint64_t number = 0U;
  bool is_unsigned = v->kind == FEMU_JSON_UINT64, is_signed = v->kind == FEMU_JSON_INT64;
  if (!femu_ps_rest_natural(is_unsigned, is_unsigned ? v->u.uint64_val : 0U, is_signed, is_signed ? v->u.int64_val : 0,
                            &number)) {
    return fail_invalid(c, "number must be a non-negative integer");
  }
  if (!femu_ps_rest_unsigned_fits(number, limit)) return fail_invalid(c, "number is too large");
  *out = number;
  return true;
}

static bool parse_u32(rest_ctx_t *c, jval_t *v, uint32_t *out) {
  uint64_t number = 0U; /* Successful parsing always supplies the value. */
  if (!parse_unsigned(c, v, UINT32_MAX, &number)) return false;
  *out = (uint32_t)number;
  return true;
}

static bool parse_usize(rest_ctx_t *c, jval_t *v, size_t *out) {
  uint64_t number;
  if (!parse_unsigned(c, v, SIZE_MAX, &number)) return false;
  *out = (size_t)number;
  return true;
}

/* serde_json's `as_i64`: integers only. */
static bool as_i64(jval_t *v, int64_t *out) {
  if (v->kind != FEMU_JSON_INT64) return false;
  *out = v->u.int64_val;
  return true;
}

/* `parse_duration`: a non-negative protobuf duration string, `<digits>[.<1-9 digits>]s`. */
static bool parse_duration(rest_ctx_t *c, jval_t *v, femu_ps_duration_t *out) {
  if (v->kind != FEMU_JSON_STRING) return fail_invalid(c, "duration must be a string");
  femu_slice_t raw = v->u.str_val;
  if (!femu_ps_duration_suffix(raw.ptr, raw.len)) return fail_invalid(c, "duration must end in s");
  size_t n = raw.len - 1U;
  size_t dot = n;
  if (!femu_config_duration_shape(raw.ptr, n, &dot)) {
    return fail_invalid(c, "duration must be a non-negative protobuf duration");
  }
  size_t frac_len = dot < n ? n - dot - 1U : 0U;
  /* The seconds are an `i128`; anything past `i64` seconds overflows the nanosecond count the core keeps. */
  uint64_t seconds = 0U;
  if (!femu_ps_duration_seconds(raw.ptr, dot, &seconds)) {
    return fail_invalid(c, femu_ps_duration_overflow(dot) == 2U ? "duration seconds are out of range"
                                                                 : "duration is out of range");
  }
  int32_t nanos = femu_ps_fraction_nanos(raw.ptr, dot + 1U, frac_len);
  out->seconds = (int64_t)seconds;
  out->nanos = nanos;
  return true;
}

/* --- Rendering --- */

static femu_ps_jv_t *str_of(rest_ctx_t *c, const char *text, size_t len) {
  return femu_ps_jv_str(&c->arena, femu_ps_jv_copy(&c->arena, femu_slice_from_bytes((const uint8_t *)text, len)));
}

static femu_ps_jv_t *duration_jv(rest_ctx_t *c, femu_ps_duration_t d) {
  char text[FEMU_PS_DURATION_TEXT_MAX];
  size_t n = femu_ps_duration_text(d.seconds, d.nanos, text);
  return str_of(c, text, n);
}

static femu_ps_jv_t *timestamp_jv(rest_ctx_t *c, int64_t nanos) {
  char text[FEMU_PS_TIMESTAMP_TEXT_MAX];
  size_t n = femu_ps_timestamp_text(nanos, text);
  return str_of(c, text, n);
}

static femu_ps_jv_t *map_jv(rest_ctx_t *c, const femu_ps_attr_t *attrs, size_t count) {
  femu_ps_jv_t *m = femu_ps_jv_obj(&c->arena);
  for (size_t i = 0U; i < count && m != NULL; i++) {
    if (!femu_ps_jv_put_slice(m, attrs[i].key, femu_ps_jv_str(&c->arena, attrs[i].value))) return NULL;
  }
  return m;
}

/* `topic_json` / `stored_topic_json`. */
static femu_ps_jv_t *topic_jv(rest_ctx_t *c, const femu_ps_topic_t *t) {
  femu_ps_jv_t *v = femu_ps_jv_obj(&c->arena);
  uint8_t fields = femu_ps_topic_fields(t->kms_key_name.len, t->tag_count, t->label_count, t->has_storage_policy,
                                        t->region_count, t->enforce_in_transit, t->has_message_retention);
  bool ok = femu_ps_jv_put(v, "name", femu_ps_jv_str(&c->arena, t->name));
  if (ok && t->schema.name.len) {
    femu_ps_jv_t *m = femu_ps_jv_obj(&c->arena);
    ok = femu_ps_jv_put(v, "schemaSettings", m) &&
         femu_ps_jv_put(m, "schema", femu_ps_jv_str(&c->arena, t->schema.name)) &&
         femu_ps_jv_put(m, "encoding", femu_ps_jv_cstr(&c->arena, t->schema.encoding == 2 ? "BINARY" : "JSON"));
    if (ok && t->schema.first.len) ok = femu_ps_jv_put(m, "firstRevisionId", femu_ps_jv_str(&c->arena, t->schema.first));
    if (ok && t->schema.last.len) ok = femu_ps_jv_put(m, "lastRevisionId", femu_ps_jv_str(&c->arena, t->schema.last));
  }
  if (ok && (fields & 1U) != 0U) ok = femu_ps_jv_put(v, "kmsKeyName", femu_ps_jv_str(&c->arena, t->kms_key_name));
  if (ok && (fields & 2U) != 0U) ok = femu_ps_jv_put(v, "tags", map_jv(c, t->tags, t->tag_count));
  if (ok && (fields & 4U) != 0U) ok = femu_ps_jv_put(v, "labels", map_jv(c, t->labels, t->label_count));
  if (ok && (fields & 8U) != 0U) {
    femu_ps_jv_t *policy = femu_ps_jv_obj(&c->arena);
    if ((fields & 16U) != 0U) {
      femu_ps_jv_t *regions = femu_ps_jv_arr(&c->arena);
      for (size_t i = 0U; i < t->region_count && ok; i++) {
        ok = femu_ps_jv_push(regions, femu_ps_jv_str(&c->arena, t->allowed_persistence_regions[i]));
      }
      ok = ok && femu_ps_jv_put(policy, "allowedPersistenceRegions", regions);
    }
    if (ok && (fields & 32U) != 0U) ok = femu_ps_jv_put(policy, "enforceInTransit", femu_ps_jv_bool(&c->arena, true));
    ok = ok && femu_ps_jv_put(v, "messageStoragePolicy", policy);
  }
  if (ok && (fields & 64U) != 0U) {
    ok = femu_ps_jv_put(v, "messageRetentionDuration", duration_jv(c, t->message_retention));
  }
  return ok ? v : NULL;
}

static bool stored_topic(rest_ctx_t *c, femu_slice_t name, femu_ps_jv_t **out, femu_ps_error_t *err) {
  femu_ps_topic_t view;
  if (!femu_ps_registry_get_topic(c->svc->reg, name, &view, err)) return false;
  *out = topic_jv(c, &view);
  if (*out == NULL) return femu_ps_fail(err, FEMU_PS_RESOURCE_EXHAUSTED, "out of memory");
  return true;
}

/* `subscription_json`, with the recorded production defaults. */
static femu_ps_jv_t *subscription_jv(rest_ctx_t *c, const femu_ps_subscription_config_t *config) {
  femu_arena_t *a = &c->arena;
  femu_slice_t topic = femu_ps_registry_reported_topic(c->svc->reg, config->name);
  if (topic.len == 0U) topic = config->topic;
  femu_ps_jv_t *v = femu_ps_jv_obj(a);
  femu_ps_jv_t *expiration = femu_ps_jv_obj(a);
  bool ok = femu_ps_jv_put(v, "name", femu_ps_jv_str(a, config->name)) &&
            femu_ps_jv_put(v, "topic", femu_ps_jv_str(a, topic)) &&
            femu_ps_jv_put(v, "ackDeadlineSeconds", femu_ps_jv_int(a, config->ack_deadline_seconds)) &&
            femu_ps_jv_put(v, "pushConfig", femu_ps_jv_obj(a)) &&
            femu_ps_jv_put(v, "messageRetentionDuration", femu_ps_jv_cstr(a, "604800s")) &&
            femu_ps_jv_put(expiration, "ttl", femu_ps_jv_cstr(a, "2678400s")) &&
            femu_ps_jv_put(v, "expirationPolicy", expiration) && femu_ps_jv_put(v, "state", femu_ps_jv_cstr(a, "ACTIVE"));
  uint32_t fields = femu_ps_subscription_fields(
      config->enable_message_ordering, config->retain_acked_messages, config->has_message_retention, config->label_count,
      config->has_expiration_policy, config->has_expiration_ttl, config->push_endpoint.len, config->filter.len,
      config->has_dead_letter_policy, config->has_retry_policy);
  if (ok && (fields & 1U) != 0U) ok = femu_ps_jv_put(v, "enableMessageOrdering", femu_ps_jv_bool(a, true));
  if (ok && (fields & 2U) != 0U) ok = femu_ps_jv_put(v, "retainAckedMessages", femu_ps_jv_bool(a, true));
  if (ok && (fields & 4U) != 0U) {
    ok = femu_ps_jv_put(v, "messageRetentionDuration", duration_jv(c, config->message_retention));
  }
  if (ok && (fields & 8U) != 0U) ok = femu_ps_jv_put(v, "labels", map_jv(c, config->labels, config->label_count));
  if (ok && (fields & 16U) != 0U) {
    femu_ps_jv_t *policy = femu_ps_jv_obj(a);
    if ((fields & 32U) != 0U) ok = femu_ps_jv_put(policy, "ttl", duration_jv(c, config->expiration_ttl));
    ok = ok && femu_ps_jv_put(v, "expirationPolicy", policy);
  }
  if (ok && ((fields & 64U) != 0U || config->wrapper_mode != 0U)) {
    femu_ps_jv_t *push = femu_ps_jv_obj(a);
    if (config->push_endpoint.len != 0U) ok = femu_ps_jv_put(push, "pushEndpoint", femu_ps_jv_str(a, config->push_endpoint));
    if (config->wrapper_mode == 1U) ok = ok && femu_ps_jv_put(push, "pubsubWrapper", femu_ps_jv_obj(a));
    if (config->wrapper_mode >= 2U) {
      femu_ps_jv_t *raw = femu_ps_jv_obj(a);
      ok = ok && femu_ps_jv_put(raw, "writeMetadata", femu_ps_jv_bool(a, config->wrapper_mode == 3U)) &&
           femu_ps_jv_put(push, "noWrapper", raw);
    }
    femu_ps_jv_t *attrs = femu_ps_jv_obj(a);
    for (size_t i = 0U; i < config->push_attribute_count && ok; i++) {
      const femu_ps_attr_t *attr = &config->push_attributes[i];
      if (c->strict && femu_ps_text_equals(attr->key.ptr, attr->key.len, (const uint8_t *)"x-goog-version", 14U)) continue;
      ok = femu_ps_jv_put_slice(attrs, attr->key, femu_ps_jv_str(a, attr->value));
    }
    if (ok && attrs != NULL && attrs->count > 0U) ok = femu_ps_jv_put(push, "attributes", attrs);
    ok = ok && femu_ps_jv_put(v, "pushConfig", push);
  }
  if (ok && (fields & 128U) != 0U) ok = femu_ps_jv_put(v, "filter", femu_ps_jv_str(a, config->filter));
  if (ok && (fields & 256U) != 0U) {
    femu_ps_jv_t *policy = femu_ps_jv_obj(a);
    ok = femu_ps_jv_put(policy, "deadLetterTopic", femu_ps_jv_str(a, config->dead_letter_topic)) &&
         femu_ps_jv_put(policy, "maxDeliveryAttempts", femu_ps_jv_int(a, config->max_delivery_attempts)) &&
         femu_ps_jv_put(v, "deadLetterPolicy", policy);
  }
  if (ok && (fields & 512U) != 0U) {
    femu_ps_jv_t *policy = femu_ps_jv_obj(a);
    ok = femu_ps_jv_put(policy, "minimumBackoff", duration_jv(c, config->retry_minimum_backoff)) &&
         femu_ps_jv_put(policy, "maximumBackoff", duration_jv(c, config->retry_maximum_backoff)) &&
         femu_ps_jv_put(v, "retryPolicy", policy);
  }
  return ok ? v : NULL;
}

/* `response["pushConfig"]["attributes"]["x-goog-version"] = "v1"` (strict create and patch). */
static bool add_push_version(rest_ctx_t *c, femu_ps_jv_t *response) {
  femu_ps_jv_t *push = femu_ps_jv_obj_at(&c->arena, response, "pushConfig");
  femu_ps_jv_t *attrs = femu_ps_jv_obj_at(&c->arena, push, "attributes");
  return femu_ps_jv_put(attrs, "x-goog-version", femu_ps_jv_cstr(&c->arena, "v1"));
}

static femu_ps_jv_t *snapshot_jv(rest_ctx_t *c, const femu_ps_snapshot_t *s) {
  femu_ps_jv_t *v = femu_ps_jv_obj(&c->arena);
  bool ok = femu_ps_jv_put(v, "name", femu_ps_jv_str(&c->arena, s->name)) &&
            femu_ps_jv_put(v, "topic", femu_ps_jv_str(&c->arena, s->topic)) &&
            femu_ps_jv_put(v, "expireTime", timestamp_jv(c, s->expire_at_nanos));
  if (ok && s->label_count > 0U) ok = femu_ps_jv_put(v, "labels", map_jv(c, s->labels, s->label_count));
  return ok ? v : NULL;
}

/* `received_json` / `stored_message_json`. */
static femu_ps_jv_t *received_jv(rest_ctx_t *c, const femu_ps_received_t *r, bool report_attempt) {
  femu_arena_t *a = &c->arena;
  const femu_ps_stored_t *m = r->message;
  femu_ps_buf_t ack;
  femu_ps_buf_init(&ack);
  femu_ps_ack_token_wire(femu_slice_from_bytes((const uint8_t *)r->ack_id, r->ack_id_len), c->strict, true, &ack);
  femu_ps_jv_t *ack_id = ack.failed ? NULL : str_of(c, ack.ptr != NULL ? ack.ptr : "", ack.len);
  femu_ps_buf_free(&ack);
  femu_ps_jv_t *message = femu_ps_jv_obj(a);
  bool ok = femu_ps_jv_put(message, "messageId", femu_ps_jv_str(a, m->message_id)) &&
            femu_ps_jv_put(message, "publishTime", timestamp_jv(c, m->publish_nanos));
  uint8_t fields = femu_ps_message_fields(m->message.data.len, m->message.attr_count, m->message.ordering_key.len,
                                          report_attempt);
  if (ok && (fields & 1U) != 0U) {
    femu_ps_buf_t b64;
    femu_ps_buf_init(&b64);
    femu_ps_base64_std(m->message.data.ptr, m->message.data.len, &b64);
    ok = !b64.failed && femu_ps_jv_put(message, "data", str_of(c, b64.ptr, b64.len));
    femu_ps_buf_free(&b64);
  }
  if (ok && (fields & 2U) != 0U) {
    ok = femu_ps_jv_put(message, "attributes", map_jv(c, m->message.attrs, m->message.attr_count));
  }
  if (ok && (fields & 4U) != 0U) {
    ok = femu_ps_jv_put(message, "orderingKey", femu_ps_jv_str(a, m->message.ordering_key));
  }
  femu_ps_jv_t *v = femu_ps_jv_obj(a);
  ok = ok && femu_ps_jv_put(v, "ackId", ack_id) && femu_ps_jv_put(v, "message", message);
  if (ok && (fields & 8U) != 0U) ok = femu_ps_jv_put(v, "deliveryAttempt", femu_ps_jv_int(a, r->delivery_attempt));
  return ok ? v : NULL;
}

static bool reply_empty(rest_ctx_t *c) {
  c->result = femu_ps_jv_obj(&c->arena);
  return c->result != NULL || fail_oom(c);
}

/* --- Queries and paging --- */


bool femu_ps_decode_query(femu_arena_t *arena, femu_slice_t raw, femu_slice_t *out) {
  uint8_t *dst = (uint8_t *)femu_arena_alloc_aligned(arena, raw.len + 1U, 1U);
  if (dst == NULL) return false;
  size_t o = 0U;
  for (size_t i = 0U; i < raw.len;) {
    uint8_t byte = 0U;
    size_t width = 1U;
    if (!femu_ps_query_step(raw.ptr, raw.len, i, &byte, &width)) return false;
    dst[o++] = byte;
    i += width;
  }
  if (!femu_utf8_validate(dst, o)) return false;
  *out = femu_slice_from_bytes(dst, o);
  return true;
}

/* `decode_query` with its refusals. */
static bool decode_query(rest_ctx_t *c, femu_slice_t raw, femu_slice_t *out) {
  if (femu_ps_decode_query(&c->arena, raw, out)) return true;
  /* Tell a malformed escape from text that is not UTF-8. */
  return fail_invalid(c, femu_ps_bad_escape(raw.ptr, raw.len) ? "invalid percent encoding in query" : "query must be UTF-8");
}

/* The next `&`-separated, non-empty pair of a query, split at its first `=`. */
static bool next_pair(femu_slice_t query, size_t *at, femu_slice_t *key, femu_slice_t *value) {
  while (*at < query.len) {
    size_t start = *at;
    size_t end = femu_ps_byte_end(query.ptr, query.len, start, '&');
    *at = end + 1U;
    if (end == start) continue;
    size_t eq = femu_ps_byte_end(query.ptr, end, start, '=');
    *key = femu_slice_from_bytes(query.ptr + start, eq - start);
    *value = eq < end ? femu_slice_from_bytes(query.ptr + eq + 1U, end - eq - 1U) : femu_slice_from_bytes(NULL, 0U);
    return true;
  }
  return false;
}

/* `str::parse::<i32>`: an optional sign and decimal digits, in range. */
/* `page_parameters`: the emulator skips a pair it cannot decode or a size it cannot read; strict refuses both. */
static bool page_parameters(rest_ctx_t *c, femu_slice_t query, int32_t *size, femu_slice_t *token) {
  *size = 0;
  *token = femu_slice_from_bytes(NULL, 0U);
  size_t at = 0U;
  femu_slice_t rk, rv;
  while (next_pair(query, &at, &rk, &rv)) {
    femu_slice_t key = femu_slice_from_bytes(NULL, 0U), value = femu_slice_from_bytes(NULL, 0U);
    bool decoded = decode_query(c, rk, &key) && decode_query(c, rv, &value);
    uint8_t which = FEMU_PS_KEY_OTHER;
    if (decoded && (cstr_eq(key, "pageSize") || cstr_eq(key, "page_size"))) which = FEMU_PS_KEY_PAGE_SIZE;
    if (decoded && (cstr_eq(key, "pageToken") || cstr_eq(key, "page_token"))) which = FEMU_PS_KEY_PAGE_TOKEN;
    int32_t parsed = 0;
    bool size_ok = which == FEMU_PS_KEY_PAGE_SIZE && femu_ps_parse_i32(value.ptr, value.len, &parsed);
    switch (femu_ps_page_param_action(c->strict, c->oom, decoded, which, size_ok)) {
      case FEMU_PS_PAGE_SKIP: c->failed = false; break;
      case FEMU_PS_PAGE_FAIL: return false;
      case FEMU_PS_PAGE_SIZE: *size = parsed; break;
      case FEMU_PS_PAGE_BAD_SIZE: return fail_invalid(c, "pageSize must be an integer");
      case FEMU_PS_PAGE_TOKEN: *token = value; break;
      default: break;
    }
  }
  return true;
}

/* `paged_collection_json` over names: the page the registry selects, rendered by `render` (NULL: the names). */
typedef femu_ps_jv_t *(*render_fn_t)(rest_ctx_t *c, femu_slice_t name, femu_ps_error_t *err);

static bool paged_names(rest_ctx_t *c, const char *field, femu_slice_t context, const femu_slice_t *names,
                        size_t count, femu_slice_t query, render_fn_t render) {
  int32_t size;
  femu_slice_t token;
  if (!page_parameters(c, query, &size, &token)) return false;
  femu_ps_page_t page;
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  if (!femu_ps_registry_paginate(c->svc->reg, context, names, count, size, token, c->strict, &page, &err)) {
    return fail_core(c, &err);
  }
  femu_ps_jv_t *response = femu_ps_jv_obj(&c->arena);
  if (response == NULL) return fail_oom(c);
  uint8_t fields = femu_ps_page_fields(page.count, page.next_page_token.len);
  if ((fields & 1U) != 0U) {
    femu_ps_jv_t *items = femu_ps_jv_arr(&c->arena);
    for (size_t i = 0U; i < page.count; i++) {
      femu_ps_jv_t *item = render != NULL ? render(c, names[page.first + i], &err)
                                          : femu_ps_jv_str(&c->arena, names[page.first + i]);
      if (item == NULL) {
        if (err.code != FEMU_PS_OK) return fail_core(c, &err);
        return fail_oom(c);
      }
      if (!femu_ps_jv_push(items, item)) return fail_oom(c);
    }
    if (!femu_ps_jv_put(response, field, items)) return fail_oom(c);
  }
  if ((fields & 2U) != 0U) {
    femu_slice_t copy = femu_ps_jv_copy(&c->arena, page.next_page_token);
    if (!femu_ps_jv_put(response, "nextPageToken", femu_ps_jv_str(&c->arena, copy))) return fail_oom(c);
  }
  c->result = response;
  return true;
}

static femu_ps_jv_t *render_topic(rest_ctx_t *c, femu_slice_t name, femu_ps_error_t *err) {
  femu_ps_jv_t *v = NULL;
  /* `stored_topic_json(..).unwrap_or_default()`: a listed topic always renders. */
  if (!stored_topic(c, name, &v, err)) {
    femu_ps_error_reset(err);
    return femu_ps_jv_obj(&c->arena);
  }
  return v;
}

static femu_ps_jv_t *render_subscription(rest_ctx_t *c, femu_slice_t name, femu_ps_error_t *err) {
  femu_ps_subscription_config_t config;
  if (!femu_ps_registry_get_subscription(c->svc->reg, name, &config, err)) return NULL;
  return subscription_jv(c, &config);
}

static femu_ps_jv_t *render_snapshot(rest_ctx_t *c, femu_slice_t name, femu_ps_error_t *err) {
  femu_ps_snapshot_t view;
  if (!femu_ps_registry_get_snapshot(c->svc->reg, name, c->at.logical, &view, err)) return NULL;
  return snapshot_jv(c, &view);
}

/* A full name in the arena, `projects/{p}/{collection}/{id}`. */
static femu_slice_t full_name(rest_ctx_t *c, femu_slice_t project, const char *collection, femu_slice_t id) {
  size_t clen = strlen(collection);
  uint64_t total = 0U;
  if (!femu_ps_full_name_len(project.len, clen, id.len, &total)) return femu_slice_from_bytes(NULL, 0U);
  size_t n = (size_t)total;
  uint8_t *p = (uint8_t *)femu_arena_alloc_aligned(&c->arena, n, 1U);
  if (p == NULL) return femu_slice_from_bytes(NULL, 0U);
  memcpy(p, "projects/", 9U);
  size_t o = 9U;
  if (project.len > 0U) memcpy(p + o, project.ptr, project.len);
  o += project.len;
  p[o++] = '/';
  memcpy(p + o, collection, clen);
  o += clen;
  p[o++] = '/';
  if (id.len > 0U) memcpy(p + o, id.ptr, id.len);
  return femu_slice_from_bytes(p, n);
}

/* `TopicName::new` / `SubscriptionName::new` then `to_full`. */
static bool resource_name(rest_ctx_t *c, bool topic, femu_slice_t project, femu_slice_t id, femu_slice_t *out) {
  femu_ps_name_t name;
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  bool ok = topic ? femu_ps_topic_name_new(project, id, &name, &err)
                  : femu_ps_subscription_name_new(project, id, &name, &err);
  if (!ok) return fail_core(c, &err);
  *out = full_name(c, project, topic ? "topics" : "subscriptions", id);
  return out->len > 0U || fail_oom(c);
}

/* --- IAM --- */

static bool policy_reply(rest_ctx_t *c, const femu_ps_policy_t *policy) {
  femu_arena_t *a = &c->arena;
  femu_ps_jv_t *v = femu_ps_jv_obj(a);
  bool ok = v != NULL;
  uint8_t fields = femu_ps_policy_fields(policy->has_version, policy->binding_count);
  if (ok && (fields & 1U) != 0U) ok = femu_ps_jv_put(v, "version", femu_ps_jv_int(a, policy->version));
  if (ok && (fields & 2U) != 0U) {
    femu_ps_jv_t *bindings = femu_ps_jv_arr(a);
    for (size_t i = 0U; i < policy->binding_count && ok; i++) {
      femu_ps_jv_t *b = femu_ps_jv_obj(a);
      femu_ps_jv_t *members = femu_ps_jv_arr(a);
      for (size_t m = 0U; m < policy->bindings[i].member_count && ok; m++) {
        ok = femu_ps_jv_push(members, femu_ps_jv_str(a, femu_ps_jv_copy(a, policy->bindings[i].members[m])));
      }
      ok = ok && femu_ps_jv_put(b, "role", femu_ps_jv_str(a, femu_ps_jv_copy(a, policy->bindings[i].role))) &&
           femu_ps_jv_put(b, "members", members) && femu_ps_jv_push(bindings, b);
    }
    ok = ok && femu_ps_jv_put(v, "bindings", bindings);
  }
  ok = ok && femu_ps_jv_put(v, "etag", femu_ps_jv_str(a, femu_ps_jv_copy(a, policy->etag)));
  if (!ok) return fail_oom(c);
  c->result = v;
  c->schema = FEMU_PS_SCHEMA_POLICY;
  return true;
}

static bool resource_policy(rest_ctx_t *c, femu_slice_t method, femu_slice_t operation, femu_slice_t resource,
                            femu_slice_t query, jval_t *body) {
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  femu_ps_policy_t policy;
  uint8_t action = femu_ps_policy_action(http_method(method), operation_code(operation));
  if (action == 1U) {
    size_t at = 0U;
    femu_slice_t rk, rv;
    while (next_pair(query, &at, &rk, &rv)) {
      femu_slice_t key, value;
      if (!decode_query(c, rk, &key)) return false;
      if (!decode_query(c, rv, &value)) return false;
      if (cstr_eq(key, "alt") || cstr_eq(key, "$alt") || cstr_eq(key, "prettyPrint") ||
          cstr_eq(key, "fields") || cstr_eq(key, "quotaUser") || cstr_eq(key, "key") ||
          cstr_eq(key, "access_token") || cstr_eq(key, "oauth_token") || cstr_eq(key, "userIp")) continue;
      if (!cstr_eq(key, "options.requestedPolicyVersion")) return fail_invalid(c, "unsupported resource policy options");
      if (!femu_ps_requested_policy_version(value.ptr, value.len)) {
        return fail_invalid(c, "unsupported resource policy options");
      }
    }
    if (!femu_ps_registry_get_policy(c->svc->reg, resource, &policy, &err)) return fail_core(c, &err);
    return policy_reply(c, &policy);
  }
  if (action != 2U) return fail_method(c);
  if (body->kind != FEMU_JSON_OBJECT) return fail_invalid(c, "policy request must be an object");
  for (size_t i = 0U; i < body->u.object_val.count; i++) {
    if (!cstr_eq(body->u.object_val.members[i].key, "policy")) {
      return fail_unknown_field(c, body->u.object_val.members[i].key);
    }
  }
  jval_t *p = obj_get(body, femu_slice_from_cstr("policy"));
  if (p == NULL || p->kind != FEMU_JSON_OBJECT) return fail_invalid(c, "policy must be an object");
  for (size_t i = 0U; i < p->u.object_val.count; i++) {
    femu_slice_t key = p->u.object_val.members[i].key;
    if (!cstr_eq(key, "version") && !cstr_eq(key, "bindings") && !cstr_eq(key, "etag")) {
      return fail_unknown_field(c, key);
    }
  }
  jval_t *etag = obj_get(p, femu_slice_from_cstr("etag"));
  if (etag == NULL || etag->kind != FEMU_JSON_STRING) return fail_invalid(c, "policy.etag must be a string");
  jval_t *version = obj_get(p, femu_slice_from_cstr("version"));
  bool has_version = version != NULL;
  uint32_t version_value = 0U;
  if (has_version) {
    if (version->kind != FEMU_JSON_INT64 || !femu_ps_policy_version_fits(version->u.int64_val)) {
      return fail_invalid(c, "policy.version must be an integer");
    }
    version_value = (uint32_t)version->u.int64_val;
  }
  femu_ps_binding_t *bindings = NULL;
  size_t binding_count = 0U;
  jval_t *bv = obj_get(p, femu_slice_from_cstr("bindings"));
  if (bv != NULL) {
    if (bv->kind != FEMU_JSON_ARRAY) return fail_invalid(c, "policy.bindings must be an array");
    binding_count = bv->u.array_val.count;
    bindings = (femu_ps_binding_t *)femu_arena_calloc(&c->arena, binding_count + 1U, sizeof(femu_ps_binding_t));
    if (bindings == NULL) return fail_oom(c);
    for (size_t i = 0U; i < binding_count; i++) {
      jval_t *b = &bv->u.array_val.items[i];
      if (b->kind != FEMU_JSON_OBJECT) return fail_invalid(c, "policy binding must be an object");
      for (size_t k = 0U; k < b->u.object_val.count; k++) {
        femu_slice_t key = b->u.object_val.members[k].key;
        if (!cstr_eq(key, "role") && !cstr_eq(key, "members")) return fail_unknown_field(c, key);
      }
      jval_t *role = obj_get(b, femu_slice_from_cstr("role"));
      if (role == NULL || role->kind != FEMU_JSON_STRING || role->u.str_val.len == 0U) {
        return fail_invalid(c, "binding.role must be a non-empty string");
      }
      jval_t *members = obj_get(b, femu_slice_from_cstr("members"));
      if (members == NULL || members->kind != FEMU_JSON_ARRAY) return fail_invalid(c, "binding.members must be an array");
      size_t mc = members->u.array_val.count;
      femu_slice_t *list = (femu_slice_t *)femu_arena_calloc(&c->arena, mc + 1U, sizeof(femu_slice_t));
      if (list == NULL) return fail_oom(c);
      for (size_t m = 0U; m < mc; m++) {
        jval_t *member = &members->u.array_val.items[m];
        if (member->kind != FEMU_JSON_STRING || member->u.str_val.len == 0U) {
          return fail_invalid(c, "binding members must be non-empty strings");
        }
        list[m] = member->u.str_val;
      }
      bindings[i].role = role->u.str_val;
      bindings[i].members = list;
      bindings[i].member_count = mc;
    }
  }
  if (!femu_ps_registry_set_policy(c->svc->reg, resource, etag->u.str_val, has_version, version_value, bindings,
                                   binding_count, &policy, &err)) {
    return fail_core(c, &err);
  }
  return policy_reply(c, &policy);
}

/* --- Topics --- */

/* `storage_policy_from_json` into a `MessageStoragePolicy` of `topic`. */
static bool storage_policy_from_json(rest_ctx_t *c, jval_t *object, femu_ps_pb_msg_t *topic) {
  jval_t *value = jfield(c, object, "messageStoragePolicy");
  if (is_null(value)) return true;
  if (value->kind != FEMU_JSON_OBJECT) return fail_invalid(c, "topic.messageStoragePolicy must be an object");
  if (!reject_duplicates(c, "topic.messageStoragePolicy", value)) return false;
  for (size_t i = 0U; i < value->u.object_val.count; i++) {
    femu_slice_t key = value->u.object_val.members[i].key;
    bool known = (femu_ps_snake_equals(key.ptr, key.len, (const uint8_t *)"allowed_persistence_regions", 27U) ||
                  femu_ps_snake_equals(key.ptr, key.len, (const uint8_t *)"enforce_in_transit", 18U)) &&
                 is_proto_json_name(key);
    if (!known) return fail_unknown_nested_field(c, key, "message_storage_policy");
  }
  femu_ps_pb_msg_t *policy = femu_ps_pb_mut_sub(&c->arena, topic, FEMU_PS_PB_TOPIC__MESSAGE_STORAGE_POLICY);
  if (policy == NULL) return fail_oom(c);
  jval_t *regions = jfield(c, value, "allowedPersistenceRegions");
  if (!is_null(regions)) {
    if (regions->kind != FEMU_JSON_ARRAY) {
      return fail_invalid(c, "topic.messageStoragePolicy.allowedPersistenceRegions must be an array");
    }
    for (size_t i = 0U; i < regions->u.array_val.count; i++) {
      jval_t *region = &regions->u.array_val.items[i];
      if (region->kind != FEMU_JSON_STRING) {
        return fail_invalid(c, "topic.messageStoragePolicy.allowedPersistenceRegions must hold strings");
      }
      if (!femu_ps_pb_add_str(&c->arena, policy, FEMU_PS_PB_MESSAGE_STORAGE_POLICY__ALLOWED_PERSISTENCE_REGIONS,
                              region->u.str_val)) {
        return fail_oom(c);
      }
    }
  }
  jval_t *enforce = jfield(c, value, "enforceInTransit");
  if (!is_null(enforce)) {
    if (enforce->kind != FEMU_JSON_BOOL) {
      return fail_invalid(c, "topic.messageStoragePolicy.enforceInTransit must be a boolean");
    }
    femu_ps_pb_set_i64(policy, FEMU_PS_PB_MESSAGE_STORAGE_POLICY__ENFORCE_IN_TRANSIT, enforce->u.bool_val ? 1 : 0);
  }
  return true;
}

/* `topic_from_json`: a wire `Topic` named by the route. */
static femu_ps_pb_msg_t *topic_from_json(rest_ctx_t *c, femu_slice_t name, jval_t *body, bool route_precedence, bool flat_patch) {
  if (body->kind != FEMU_JSON_OBJECT) {
    fail_invalid(c, "topic must be an object");
    return NULL;
  }
  if (!reject_duplicates(c, "topic", body)) return NULL;
  for (size_t i = 0U; i < body->u.object_val.count; i++) {
    femu_slice_t key = body->u.object_val.members[i].key;
    if (flat_patch && femu_ps_snake_equals(key.ptr, key.len, (const uint8_t *)"update_mask", 11U)) continue;
    if (femu_ps_pb_is_declared_topic_field(snake_case(&c->arena, key)) && is_proto_json_name(key)) continue;
    fail_unknown_field(c, key);
    return NULL;
  }
  jval_t *body_name = jfield(c, body, "name");
  if (!is_null(body_name)) {
    if (body_name->kind != FEMU_JSON_STRING) {
      fail_invalid(c, "topic.name must be a string");
      return NULL;
    }
    if (!route_precedence && !femu_ps_text_equals(body_name->u.str_val.ptr, body_name->u.str_val.len, name.ptr, name.len)) {
      fail_invalid(c, "topic.name must match the request path");
      return NULL;
    }
  }
  femu_ps_pb_msg_t *topic = femu_ps_pb_new(&c->arena, &femu_ps_pb_descs[FEMU_PS_PB_T_TOPIC]);
  if (topic == NULL || !femu_ps_pb_set_str(topic, FEMU_PS_PB_TOPIC__NAME, name)) {
    fail_oom(c);
    return NULL;
  }
  femu_ps_attr_t *labels;
  size_t label_count;
  if (!object_strings(c, body, "labels", &labels, &label_count)) return NULL;
  for (size_t i = 0U; i < label_count; i++) {
    if (!femu_ps_pb_map_put_str(&c->arena, topic, FEMU_PS_PB_TOPIC__LABELS, labels[i].key, labels[i].value)) {
      fail_oom(c);
      return NULL;
    }
  }
  jval_t *settings = jfield(c, body, "schemaSettings");
  if (!is_null(settings)) {
    if (settings->kind != FEMU_JSON_OBJECT) {
      fail_invalid(c, "schemaSettings must be an object");
      return NULL;
    }
    femu_ps_pb_msg_t *m = femu_ps_pb_mut_sub(&c->arena, topic, FEMU_PS_PB_TOPIC__SCHEMA_SETTINGS);
    if (!m) { fail_oom(c); return NULL; }
    const char *keys[] = {"schema", "encoding", "firstRevisionId", "lastRevisionId"};
    for (unsigned i = 0; i < 4; i++) {
      jval_t *value = jfield(c, settings, keys[i]);
      if (is_null(value)) continue;
      if (value->kind != FEMU_JSON_STRING) { fail_invalid(c, "Invalid schemaSettings"); return NULL; }
      femu_slice_t s = value->u.str_val;
      if (i != 1) femu_ps_pb_set_str(m, i, s);
      else if (cstr_eq(s, "JSON") || cstr_eq(s, "BINARY")) femu_ps_pb_set_i64(m, i, cstr_eq(s, "JSON") ? 1 : 2);
      else { fail_invalid(c, "Invalid encoding"); return NULL; }
    }
  }
  jval_t *retention = jfield(c, body, "messageRetentionDuration");
  if (!is_null(retention)) {
    femu_ps_duration_t d;
    if (!parse_duration(c, retention, &d)) return NULL;
    femu_ps_pb_msg_t *duration = femu_ps_pb_mut_sub(&c->arena, topic, FEMU_PS_PB_TOPIC__MESSAGE_RETENTION_DURATION);
    if (duration == NULL) {
      fail_oom(c);
      return NULL;
    }
    femu_ps_pb_time_write(duration, (femu_ps_pb_time_t){d.seconds, d.nanos});
  }
  jval_t *kms = jfield(c, body, "kmsKeyName");
  if (!is_null(kms)) {
    if (kms->kind != FEMU_JSON_STRING) {
      fail_invalid(c, "topic.kmsKeyName must be a string");
      return NULL;
    }
    femu_ps_pb_set_str(topic, FEMU_PS_PB_TOPIC__KMS_KEY_NAME, kms->u.str_val);
  }
  if (!storage_policy_from_json(c, body, topic)) return NULL;
  if (!is_null(jfield(c, body, "ingestionDataSourceSettings")) &&
      femu_ps_pb_mut_sub(&c->arena, topic, FEMU_PS_PB_TOPIC__INGESTION_DATA_SOURCE_SETTINGS) == NULL) {
    fail_oom(c);
    return NULL;
  }
  jval_t *transforms = jfield(c, body, "messageTransforms");
  if (!is_null(transforms)) {
    if (transforms->kind != FEMU_JSON_ARRAY) {
      fail_invalid(c, "topic.messageTransforms must be an array");
      return NULL;
    }
    if (transforms->u.array_val.count > 0U &&
        femu_ps_pb_add_sub(&c->arena, topic, FEMU_PS_PB_TOPIC__MESSAGE_TRANSFORMS) == NULL) {
      fail_oom(c);
      return NULL;
    }
  }
  jval_t *tags = jfield(c, body, "tags");
  if (!is_null(tags)) {
    if (tags->kind != FEMU_JSON_OBJECT) {
      fail_invalid(c, "topic.tags must be an object");
      return NULL;
    }
    for (size_t i = 0U; i < tags->u.object_val.count; i++) {
      const femu_json_member_t *m = &tags->u.object_val.members[i];
      if (m->value->kind != FEMU_JSON_STRING) {
        fail_invalid(c, "topic.tags values must be strings");
        return NULL;
      }
      if (!femu_ps_pb_map_put_str(&c->arena, topic, FEMU_PS_PB_TOPIC__TAGS, m->key, m->value->u.str_val)) {
        fail_oom(c);
        return NULL;
      }
    }
  }
  femu_ps_pb_normalize(topic);
  return topic;
}

static bool create_topic(rest_ctx_t *c, femu_slice_t name, jval_t *body) {
  femu_ps_pb_msg_t *topic = topic_from_json(c, name, body, c->strict, false);
  if (topic == NULL) return false;
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  femu_ps_topic_t options;
  femu_ps_jv_t *rendered;
  if (!femu_ps_topic_from_pb(&c->arena, topic, c->strict, &options, &err) ||
      !femu_ps_registry_create_topic(c->svc->reg, &options, &err) || !stored_topic(c, name, &rendered, &err)) {
    return fail_core(c, &err);
  }
  femu_ps_service_retry_dead_letters(c->svc, c->at);
  c->result = rendered;
  return true;
}

static bool patch_mask(rest_ctx_t *c, femu_slice_t query, jval_t *body) {
  if (!body || body->kind != FEMU_JSON_OBJECT) return fail_invalid(c, "update requires an object");
  if (!reject_duplicates(c, "update", body)) return false;
  size_t at = 0U;
  femu_slice_t rk, rv, key;
  while (next_pair(query, &at, &rk, &rv)) {
    if (!decode_query(c, rk, &key)) return false;
    if (!femu_ps_snake_equals(key.ptr, key.len, (const uint8_t *)"update_mask", 11U)) continue;
    if (c->query_mask.kind == FEMU_JSON_STRING || jfield(c, body, "updateMask"))
      return fail_invalid(c, "updateMask must be specified only once");
    if (!decode_query(c, rv, &c->query_mask.u.str_val)) return false;
    c->query_mask.kind = FEMU_JSON_STRING;
  }
  return true;
}

static bool update_topic(rest_ctx_t *c, femu_slice_t name, jval_t *body) {
  jval_t *topic_body = jfield(c, body, "topic");
  if (topic_body == NULL) topic_body = body;
  femu_ps_pb_msg_t *topic = topic_from_json(c, name, topic_body, false, topic_body == body);
  if (topic == NULL) return false;
  jval_t *mask = c->query_mask.kind == FEMU_JSON_STRING ? &c->query_mask : jfield(c, body, "updateMask");
  if (mask == NULL || mask->kind != FEMU_JSON_STRING) {
    return fail_invalid(c, "updateMask must be a comma-separated string");
  }
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  femu_slice_t text = mask->u.str_val;
  if (text.len == 0U && !femu_ps_pb_validate_subscription_update_path(text, &err)) return fail_core(c, &err);
  femu_ps_pb_msg_t *request = femu_ps_pb_new(&c->arena, &femu_ps_pb_descs[FEMU_PS_PB_T_UPDATE_TOPIC_REQUEST]);
  femu_ps_pb_msg_t *field_mask =
      request != NULL ? femu_ps_pb_mut_sub(&c->arena, request, FEMU_PS_PB_UPDATE_TOPIC_REQUEST__UPDATE_MASK) : NULL;
  if (field_mask == NULL) return fail_oom(c);
  size_t start = 0U;
  for (;;) {
    size_t end = femu_ps_byte_end(text.ptr, text.len, start, ',');
    femu_slice_t path = femu_slice_from_bytes(text.ptr + start, end - start);
    if (!is_proto_json_name(path)) return fail_invalid3(c, "unknown update_mask path ", path, "");
    if (!femu_ps_pb_add_str(&c->arena, field_mask, FEMU_PS_PB_FIELD_MASK__PATHS, snake_case(&c->arena, path))) {
      return fail_oom(c);
    }
    if (end == text.len) break;
    start = end + 1U;
  }
  /* The request carries the topic as read; the update reads the selected fields of it. */
  femu_ps_pb_msg_t *slot = femu_ps_pb_mut_sub(&c->arena, request, FEMU_PS_PB_UPDATE_TOPIC_REQUEST__TOPIC);
  if (slot == NULL) return fail_oom(c);
  *slot = *topic;
  if (!femu_ps_pb_validate_topic_update_options(request, c->strict, &err)) return fail_core(c, &err);
  femu_ps_topic_update_t update;
  bool supported;
  if (!femu_ps_topic_update_from_mask(&c->arena, c->svc->reg, name, topic, field_mask, &update, &supported, &err)) {
    return fail_core(c, &err);
  }
  if (!supported) return fail_unimplemented(c, "UpdateTopic is not supported by the Pub/Sub emulator");
  update.logical_now = c->at.logical;
  if (!femu_ps_registry_update_topic(c->svc->reg, name, &update, c->strict, &err)) return fail_core(c, &err);
  femu_ps_jv_t *rendered;
  if (!stored_topic(c, name, &rendered, &err)) return fail_core(c, &err);
  c->result = rendered;
  return true;
}

/* `message_from_json`. */
static bool message_from_json(rest_ctx_t *c, jval_t *value, femu_ps_message_t *out) {
  memset(out, 0, sizeof(*out));
  if (value->kind != FEMU_JSON_OBJECT) return fail_invalid(c, "each published message must be an object");
  jval_t *data = jfield(c, value, "data");
  if (data != NULL && data->kind == FEMU_JSON_STRING) {
    femu_ps_buf_t why;
    femu_ps_buf_init(&why);
    if (!femu_ps_base64_std_decode(&c->arena, data->u.str_val, &out->data, &why)) {
      if (why.len == 0U) {
        femu_ps_buf_free(&why);
        return fail_oom(c);
      }
      fail_invalid(c, "message data is not base64: ");
      femu_ps_buf_bytes(&c->error.message, why.ptr, why.len);
      femu_ps_buf_free(&why);
      return false;
    }
    femu_ps_buf_free(&why);
    /* The reference allocates three bytes per base64 quad and keeps the allocation after truncating. */
    out->reference_wire_slack = femu_ps_wire_slack(data->u.str_val.len, out->data.len);
  }
  if (jfield(c, value, "attributes") != NULL) {
    femu_ps_attr_t *attrs;
    size_t count;
    if (!object_strings(c, value, "attributes", &attrs, &count)) return false;
    out->attrs = attrs;
    out->attr_count = count;
  }
  jval_t *key = jfield(c, value, "orderingKey");
  if (key != NULL && key->kind == FEMU_JSON_STRING) out->ordering_key = key->u.str_val;
  return true;
}

static bool publish(rest_ctx_t *c, femu_slice_t topic, jval_t *body) {
  jval_t *messages = jfield(c, body, "messages");
  if (messages == NULL || messages->kind != FEMU_JSON_ARRAY) return fail_invalid(c, "publish requires a messages array");
  size_t count = messages->u.array_val.count;
  uint64_t slots = 0U;
  femu_ps_message_t *list =
      femu_ps_slots_plus_one(count, &slots) ? (femu_ps_message_t *)femu_arena_calloc(&c->arena, (size_t)slots, sizeof(femu_ps_message_t)) : NULL;
  if (list == NULL) return fail_oom(c);
  for (size_t i = 0U; i < count; i++) {
    if (!message_from_json(c, &messages->u.array_val.items[i], &list[i])) return false;
  }
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  if (c->strict && !femu_ps_admit_message_count(count, &err)) return fail_core(c, &err);
  femu_ps_published_t published;
  femu_ps_published_init(&published);
  if (!femu_ps_service_publish(c->svc, topic, list, count, c->at, &published, &err)) {
    femu_ps_published_free(&published);
    return fail_core(c, &err);
  }
  femu_ps_jv_t *ids = femu_ps_jv_arr(&c->arena);
  bool ok = ids != NULL;
  for (size_t i = 0U; i < published.count && ok; i++) {
    ok = femu_ps_jv_push(ids, femu_ps_jv_str(&c->arena, femu_ps_jv_copy(&c->arena, published.messages[i]->message_id)));
  }
  femu_ps_published_free(&published);
  femu_ps_jv_t *response = femu_ps_jv_obj(&c->arena);
  if (!ok || !femu_ps_jv_put(response, "messageIds", ids)) return fail_oom(c);
  c->result = response;
  return true;
}

static bool dispatch_topic(rest_ctx_t *c, femu_slice_t method, const femu_slice_t *parts, size_t n,
                           femu_slice_t project, femu_slice_t query, jval_t *body) {
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  uint8_t verb = http_method(method);
  uint8_t second = 0U;
  if (n >= 2U && cstr_eq(parts[1], "subscriptions")) second = 1U;
  if (n >= 2U && cstr_eq(parts[1], "snapshots")) second = 2U;
  uint8_t route = femu_ps_collection_route(verb, n, second);
  if (route == FEMU_PS_COLL_METHOD) return fail_method(c);
  if (route == FEMU_PS_COLL_LIST) {
    femu_ps_names_t names = {NULL, 0U};
    if (!femu_ps_registry_list_topics(c->svc->reg, project, &names)) return fail_oom(c);
    c->schema = FEMU_PS_SCHEMA_TOPICS;
    femu_slice_t context = full_name(c, project, "topics", femu_slice_from_bytes(NULL, 0U));
    context.len--; /* `projects/{p}/topics` */
    bool ok = paged_names(c, "topics", context, names.items, names.count, query, render_topic);
    femu_ps_names_free(&names);
    return ok;
  }
  if (route == FEMU_PS_COLL_TOPIC_SUBS || route == FEMU_PS_COLL_TOPIC_SNAPS) {
    femu_slice_t topic;
    if (!resource_name(c, true, project, parts[0], &topic)) return false;
    bool subscriptions = route == FEMU_PS_COLL_TOPIC_SUBS;
    bool exists = femu_ps_registry_topic_exists(c->svc->reg, topic);
    femu_ps_names_t names = {NULL, 0U};
    uint8_t listing = femu_ps_topic_listing(subscriptions, exists, c->strict);
    if (listing == FEMU_PS_LISTING_NOT_FOUND) {
      return fail_invalid3(c, "", parts[0], ""), fail_not_found(c, "Resource not found (resource="),
             femu_ps_buf_slice(&c->error.message, parts[0]), femu_ps_buf_str(&c->error.message, ")."), false;
    }
    if (listing == FEMU_PS_LISTING_READ) {
      bool read = subscriptions ? femu_ps_registry_topic_subscriptions(c->svc->reg, topic, &names, &err)
                                : femu_ps_registry_list_topic_snapshots(c->svc->reg, topic, c->at.logical, &names, &err);
      if (!read) return fail_core(c, &err);
    }
    c->schema = subscriptions ? FEMU_PS_SCHEMA_SUBSCRIPTIONS : FEMU_PS_SCHEMA_SNAPSHOTS;
    size_t clen = topic.len + 1U + parts[1].len;
    uint8_t *context = (uint8_t *)femu_arena_alloc_aligned(&c->arena, clen, 1U);
    if (context == NULL) {
      femu_ps_names_free(&names);
      return fail_oom(c);
    }
    memcpy(context, topic.ptr, topic.len);
    context[topic.len] = '/';
    memcpy(context + topic.len + 1U, parts[1].ptr, parts[1].len);
    bool ok = paged_names(c, subscriptions ? "subscriptions" : "snapshots", femu_slice_from_bytes(context, clen),
                          names.items, names.count, query, NULL);
    femu_ps_names_free(&names);
    return ok;
  }
  if (route == FEMU_PS_COLL_NOT_FOUND) return fail_route(c, "invalid topic resource path");
  femu_slice_t id;
  size_t colon;
  femu_slice_t operation = leaf_operation(parts[0], &id, &colon);
  bool has_operation = colon < parts[0].len;
  uint8_t op = has_operation ? operation_code(operation) : FEMU_PS_OP_OTHER;
  femu_slice_t topic;
  if (!resource_name(c, true, project, id, &topic)) return false;
  c->schema = op == FEMU_PS_OP_PUBLISH ? FEMU_PS_SCHEMA_PUBLISH : FEMU_PS_SCHEMA_TOPIC;
  switch (femu_ps_topic_action(verb, has_operation, op)) {
    case FEMU_PS_ACT_CREATE: return create_topic(c, topic, body);
    case FEMU_PS_ACT_UPDATE: return patch_mask(c, query, body) && update_topic(c, topic, body);
    case FEMU_PS_ACT_GET: {
      femu_ps_jv_t *rendered;
      if (!stored_topic(c, topic, &rendered, &err)) return fail_resource_get(c, &err, id);
      c->result = rendered;
      return true;
    }
    case FEMU_PS_ACT_DELETE:
      if (!femu_ps_registry_delete_topic(c->svc->reg, topic, &err)) return fail_core(c, &err);
      femu_ps_service_retry_dead_letters(c->svc, c->at);
      return reply_empty(c);
    case FEMU_PS_ACT_PUBLISH: return publish(c, topic, body);
    default: return fail_method(c);
  }
}

/* --- Subscriptions --- */

/* The fields a REST subscription body may carry (`SUPPORTED_SUBSCRIPTION_FIELDS`, convert.rs). */
static bool supported_subscription_field(femu_slice_t field, const jval_t *value, bool patch) {
  static const char *const k_fields[] = {"name",
                                         "topic",
                                         "push_config",
                                         "ack_deadline_seconds",
                                         "retain_acked_messages",
                                         "message_retention_duration",
                                         "labels",
                                         "enable_message_ordering",
                                         "expiration_policy",
                                         "filter",
                                         "dead_letter_policy",
                                         "retry_policy"};
  for (size_t i = 0U; i < sizeof(k_fields) / sizeof(k_fields[0]); i++) {
    if (cstr_eq(field, k_fields[i])) return true;
  }
  if (patch && cstr_eq(field, "state")) {
    return value->kind == FEMU_JSON_NULL || (value->kind == FEMU_JSON_INT64 && value->u.int64_val == 0) ||
           (value->kind == FEMU_JSON_UINT64 && value->u.uint64_val == 0U) ||
           (value->kind == FEMU_JSON_STRING && cstr_eq(value->u.str_val, "STATE_UNSPECIFIED"));
  }
  bool transforms = cstr_eq(field, "message_transforms");
  bool sink = femu_ps_sink_path(cstr_eq(field, "bigquery_config"), cstr_eq(field, "cloud_storage_config"),
                                cstr_eq(field, "bigtable_config"), transforms);
  return femu_ps_option_default(value->kind == FEMU_JSON_NULL,
                                cstr_eq(field, "enable_exactly_once_delivery") || cstr_eq(field, "detached"),
                                value->kind == FEMU_JSON_BOOL && !value->u.bool_val,
                                (sink && !transforms) || cstr_eq(field, "tags") ||
                                    (patch && cstr_eq(field, "analytics_hub_subscription_info")),
                                value->kind == FEMU_JSON_OBJECT && value->u.object_val.count == 0U,
                                transforms, value->kind == FEMU_JSON_ARRAY && value->u.array_val.count == 0U);
}

static bool validate_subscription_body(rest_ctx_t *c, femu_slice_t name, jval_t *body, bool route_precedence) {
  if (body->kind != FEMU_JSON_OBJECT) return fail_invalid(c, "subscription must be an object");
  if (!reject_duplicates(c, "subscription", body)) return false;
  for (size_t i = 0U; i < body->u.object_val.count; i++) {
    femu_slice_t key = body->u.object_val.members[i].key;
    femu_slice_t field = snake_case(&c->arena, key);
    if (femu_ps_pb_is_declared_subscription_field(field)) {
      if (supported_subscription_field(field, body->u.object_val.members[i].value, false)) continue;
      fail_unimplemented(c, "subscription.");
      femu_ps_buf_slice(&c->error.message, field);
      femu_ps_buf_str(&c->error.message, " is not supported by the Pub/Sub emulator");
      return false;
    }
    return fail_unknown_field(c, key);
  }
  jval_t *body_name = jfield(c, body, "name");
  if (!is_null(body_name)) {
    if (body_name->kind != FEMU_JSON_STRING) return fail_invalid(c, "subscription.name must be a string");
    if (!route_precedence && !femu_ps_text_equals(body_name->u.str_val.ptr, body_name->u.str_val.len, name.ptr, name.len)) {
      return fail_invalid(c, "subscription.name must match the request path");
    }
  }
  return true;
}

static bool parse_bool_field(rest_ctx_t *c, jval_t *body, const char *name, bool *out);

/* `parse_push_config`: through `push_config_from_proto`. */
static bool parse_push_config(rest_ctx_t *c, jval_t *value, femu_slice_t *endpoint, const femu_ps_attr_t **attrs,
                              size_t *attr_count, uint32_t *wrapper) {
  if (value->kind != FEMU_JSON_OBJECT) return fail_invalid(c, "pushConfig must be an object");
  if (!reject_duplicates(c, "pushConfig", value)) return false;
  jval_t *wrapped = jfield(c, value, "pubsubWrapper");
  jval_t *raw = jfield(c, value, "noWrapper");
  if (is_null(wrapped)) wrapped = NULL;
  if (is_null(raw)) raw = NULL;
  bool metadata = false;
  if (wrapped && (wrapped->kind != FEMU_JSON_OBJECT || wrapped->u.object_val.count != 0U))
    return fail_invalid(c, "pubsubWrapper must be an empty object");
  if (raw) {
    if (raw->kind != FEMU_JSON_OBJECT) return fail_invalid(c, "noWrapper must be an object");
    if (!reject_duplicates(c, "noWrapper", raw) || (!is_null(jfield(c, raw, "writeMetadata")) && !parse_bool_field(c, raw, "writeMetadata", &metadata))) return false;
    if (raw->u.object_val.count > (jfield(c, raw, "writeMetadata") ? 1U : 0U)) return fail_invalid(c, "unknown noWrapper field");
  }
  *wrapper = femu_ps_wrapper_mode(wrapped != NULL, raw != NULL, metadata);
  if (*wrapper == 4U) return fail_invalid(c, "pubsubWrapper and noWrapper are mutually exclusive");
  for (size_t i = 0U; i < value->u.object_val.count; i++) {
    femu_slice_t key = value->u.object_val.members[i].key;
    if (femu_ps_snake_equals(key.ptr, key.len, (const uint8_t *)"pubsub_wrapper", 14U) ||
        femu_ps_snake_equals(key.ptr, key.len, (const uint8_t *)"no_wrapper", 10U)) continue;
    if (!femu_ps_snake_equals(key.ptr, key.len, (const uint8_t *)"push_endpoint", 13U) &&
        !femu_ps_snake_equals(key.ptr, key.len, (const uint8_t *)"attributes", 10U) &&
        !femu_ps_snake_equals(key.ptr, key.len, (const uint8_t *)"oidc_token", 10U)) {
      fail_unimplemented(c, "pushConfig.");
      femu_ps_buf_slice(&c->error.message, key);
      femu_ps_buf_str(&c->error.message, " is not supported by the Pub/Sub emulator");
      return false;
    }
  }
  femu_ps_pb_msg_t *push = femu_ps_pb_new(&c->arena, &femu_ps_pb_descs[FEMU_PS_PB_T_PUSH_CONFIG]);
  if (push == NULL) return fail_oom(c);
  jval_t *ep = jfield(c, value, "pushEndpoint");
  if (*wrapper && (is_null(ep) || ep->kind != FEMU_JSON_STRING || !ep->u.str_val.len))
    return fail_invalid(c, "pushConfig wrapper requires pushEndpoint");
  if (!is_null(ep)) {
    if (ep->kind != FEMU_JSON_STRING) return fail_invalid(c, "pushConfig.pushEndpoint must be a string");
    femu_ps_pb_set_str(push, FEMU_PS_PB_PUSH_CONFIG__PUSH_ENDPOINT, ep->u.str_val);
  }
  jval_t *oidc = jfield(c, value, "oidcToken");
  if (!is_null(oidc)) {
    if (oidc->kind != FEMU_JSON_OBJECT) return fail_invalid(c, "oidcToken must be an object");
    if (oidc->u.object_val.count > 0U) {
      return fail_unimplemented(c, "pushConfig.oidcToken is not supported by the Pub/Sub emulator");
    }
    if (femu_ps_pb_mut_sub(&c->arena, push, FEMU_PS_PB_PUSH_CONFIG__OIDC_TOKEN) == NULL) return fail_oom(c);
  }
  femu_ps_attr_t *pairs;
  size_t pair_count;
  if (!object_strings(c, value, "attributes", &pairs, &pair_count)) return false;
  for (size_t i = 0U; i < pair_count; i++) {
    if (!femu_ps_pb_map_put_str(&c->arena, push, FEMU_PS_PB_PUSH_CONFIG__ATTRIBUTES, pairs[i].key, pairs[i].value)) {
      return fail_oom(c);
    }
  }
  femu_ps_pb_normalize(push);
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  if (*wrapper == 1U && !femu_ps_pb_mut_sub(&c->arena, push, FEMU_PS_PB_PUSH_CONFIG__PUBSUB_WRAPPER)) return fail_oom(c);
  if (*wrapper >= 2U) {
    femu_ps_pb_msg_t *no_wrapper = femu_ps_pb_mut_sub(&c->arena, push, FEMU_PS_PB_PUSH_CONFIG__NO_WRAPPER);
    if (!no_wrapper || !femu_ps_pb_set_i64(no_wrapper, FEMU_PS_PB_PUSH_CONFIG_NO_WRAPPER__WRITE_METADATA, metadata))
      return fail_oom(c);
  }
  if (!femu_ps_pb_push_config_read(&c->arena, push, c->strict, endpoint, attrs, attr_count, wrapper, &err)) {
    return fail_core(c, &err);
  }
  return true;
}

static bool parse_expiration_policy(rest_ctx_t *c, jval_t *value, bool *has_ttl, femu_ps_duration_t *ttl) {
  if (value->kind != FEMU_JSON_OBJECT) return fail_invalid(c, "expirationPolicy must be an object");
  if (!reject_duplicates(c, "expirationPolicy", value)) return false;
  for (size_t i = 0U; i < value->u.object_val.count; i++) {
    femu_slice_t key = value->u.object_val.members[i].key;
    if (!femu_ps_text_equals(key.ptr, key.len, (const uint8_t *)"ttl", 3U)) return fail_invalid(c, "unknown expirationPolicy field");
  }
  jval_t *t = jfield(c, value, "ttl");
  *has_ttl = !is_null(t);
  return is_null(t) || parse_duration(c, t, ttl);
}

/* `parse_ack_deadline`: absent or zero is the default. */
static bool parse_ack_deadline(rest_ctx_t *c, jval_t *value, uint32_t *out) {
  uint32_t seconds = 0U;
  if (!is_null(value) && !parse_u32(c, value, &seconds)) return false;
  _Static_assert(FEMU_PS_DEFAULT_ACK_DEADLINE_SECONDS == 10U, "the default in femu_ps_rest_ack_seconds");
  *out = femu_ps_rest_ack_seconds(seconds);
  return true;
}

static bool parse_dead_letter_policy(rest_ctx_t *c, jval_t *value, femu_slice_t *topic, uint32_t *attempts) {
  if (value->kind != FEMU_JSON_OBJECT) return fail_invalid(c, "deadLetterPolicy must be an object");
  if (!reject_duplicates(c, "deadLetterPolicy", value)) return false;
  for (size_t i = 0U; i < value->u.object_val.count; i++) {
    femu_slice_t key = value->u.object_val.members[i].key;
    if (!femu_ps_snake_equals(key.ptr, key.len, (const uint8_t *)"dead_letter_topic", 17U) &&
        !femu_ps_snake_equals(key.ptr, key.len, (const uint8_t *)"max_delivery_attempts", 21U)) {
      return fail_invalid3(c, "unknown deadLetterPolicy field ", key, "");
    }
  }
  if (!string_field(c, value, "deadLetterTopic", topic)) return false;
  femu_ps_name_t parsed;
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  if (!femu_ps_topic_name_parse(*topic, &parsed, &err)) return fail_core(c, &err);
  uint32_t n = 0U;
  jval_t *max = jfield(c, value, "maxDeliveryAttempts");
  if (!is_null(max) && !parse_u32(c, max, &n)) return false;
  _Static_assert(FEMU_PS_MIN_DEAD_LETTER_ATTEMPTS == 5U, "the minimum in femu_ps_dead_letter_attempts");
  *attempts = femu_ps_dead_letter_attempts(n);
  return true;
}

static bool parse_retry_policy(rest_ctx_t *c, jval_t *value, femu_ps_duration_t *minimum, femu_ps_duration_t *maximum) {
  if (value->kind != FEMU_JSON_OBJECT) return fail_invalid(c, "retryPolicy must be an object");
  if (!reject_duplicates(c, "retryPolicy", value)) return false;
  for (size_t i = 0U; i < value->u.object_val.count; i++) {
    femu_slice_t key = value->u.object_val.members[i].key;
    if (!femu_ps_snake_equals(key.ptr, key.len, (const uint8_t *)"minimum_backoff", 15U) &&
        !femu_ps_snake_equals(key.ptr, key.len, (const uint8_t *)"maximum_backoff", 15U)) {
      return fail_invalid3(c, "unknown retryPolicy field ", key, "");
    }
  }
  *minimum = (femu_ps_duration_t){FEMU_PS_DEFAULT_RETRY_MINIMUM_BACKOFF_SECONDS, 0};
  *maximum = (femu_ps_duration_t){FEMU_PS_MAX_RETRY_BACKOFF_SECONDS, 0};
  jval_t *lo = jfield(c, value, "minimumBackoff");
  if (!is_null(lo) && !parse_duration(c, lo, minimum)) return false;
  jval_t *hi = jfield(c, value, "maximumBackoff");
  return is_null(hi) || parse_duration(c, hi, maximum);
}

static bool parse_bool_field(rest_ctx_t *c, jval_t *body, const char *name, bool *out) {
  jval_t *v = jfield(c, body, name);
  *out = false;
  if (is_null(v)) return true;
  if (v->kind != FEMU_JSON_BOOL) {
    fail_invalid(c, name);
    femu_ps_buf_str(&c->error.message, " must be a boolean");
    return false;
  }
  *out = v->u.bool_val;
  return true;
}

static bool reply_subscription(rest_ctx_t *c, femu_slice_t name, bool push_version) {
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  femu_ps_subscription_config_t config;
  if (!femu_ps_registry_get_subscription(c->svc->reg, name, &config, &err)) return fail_core(c, &err);
  femu_ps_jv_t *response = subscription_jv(c, &config);
  if (response == NULL || (push_version && !add_push_version(c, response))) return fail_oom(c);
  c->result = response;
  return true;
}

static bool create_subscription(rest_ctx_t *c, femu_slice_t name, jval_t *body) {
  if (!validate_subscription_body(c, name, body, c->strict)) return false;
  femu_ps_subscription_config_t config;
  memset(&config, 0, sizeof(config));
  config.name = name;
  if (!string_field(c, body, "topic", &config.topic)) return false;
  femu_ps_name_t parsed;
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  if (!femu_ps_topic_name_parse(config.topic, &parsed, &err)) return fail_core(c, &err);
  if (!parse_ack_deadline(c, jfield(c, body, "ackDeadlineSeconds"), &config.ack_deadline_seconds)) return false;
  jval_t *filter = jfield(c, body, "filter");
  if (!is_null(filter)) {
    if (filter->kind != FEMU_JSON_STRING) return fail_invalid(c, "filter must be a string");
    config.filter = filter->u.str_val;
  }
  femu_ps_filter_t *parsed_filter = (femu_ps_filter_t *)malloc(sizeof(femu_ps_filter_t));
  if (parsed_filter == NULL) return fail_oom(c);
  bool filter_ok = femu_ps_filter_parse(parsed_filter, config.filter.ptr, config.filter.len, &err);
  free(parsed_filter);
  if (!filter_ok) return fail_core(c, &err);
  if (!parse_bool_field(c, body, "enableMessageOrdering", &config.enable_message_ordering)) return false;
  jval_t *push = jfield(c, body, "pushConfig");
  if (!is_null(push) &&
      !parse_push_config(c, push, &config.push_endpoint, &config.push_attributes, &config.push_attribute_count, &config.wrapper_mode)) {
    return false;
  }
  jval_t *dead_letter = jfield(c, body, "deadLetterPolicy");
  if (!is_null(dead_letter)) {
    config.has_dead_letter_policy = true;
    if (!parse_dead_letter_policy(c, dead_letter, &config.dead_letter_topic, &config.max_delivery_attempts)) {
      return false;
    }
  }
  jval_t *retry = jfield(c, body, "retryPolicy");
  if (!is_null(retry)) {
    config.has_retry_policy = true;
    if (!parse_retry_policy(c, retry, &config.retry_minimum_backoff, &config.retry_maximum_backoff)) return false;
  }
  if (!parse_bool_field(c, body, "retainAckedMessages", &config.retain_acked_messages)) return false;
  jval_t *retention = jfield(c, body, "messageRetentionDuration");
  if (!is_null(retention)) {
    config.has_message_retention = true;
    if (!parse_duration(c, retention, &config.message_retention)) return false;
  }
  femu_ps_attr_t *labels;
  if (!object_strings(c, body, "labels", &labels, &config.label_count)) return false;
  config.labels = labels;
  jval_t *expiration = jfield(c, body, "expirationPolicy");
  if (!is_null(expiration)) {
    config.has_expiration_policy = true;
    if (!parse_expiration_policy(c, expiration, &config.has_expiration_ttl, &config.expiration_ttl)) return false;
  }
  if (c->strict) {
    if (!femu_ps_pb_validate_strict_ack_deadline(femu_ps_ack_i32(config.ack_deadline_seconds), &err)) {
      return fail_core(c, &err);
    }
    if (!config.has_message_retention) {
      config.has_message_retention = true;
      config.message_retention = (femu_ps_duration_t){604800, 0};
      int ttl_vs_week = config.has_expiration_policy && config.has_expiration_ttl
                            ? femu_ps_duration_cmp(config.expiration_ttl.seconds, config.expiration_ttl.nanos, 604800, 0)
                            : 0;
      if (femu_ps_retention_from_ttl(config.has_expiration_policy, config.has_expiration_ttl, ttl_vs_week)) {
        config.message_retention = config.expiration_ttl;
      }
    }
    if (!femu_ps_subscription_config_validate_production(&config, &err)) return fail_core(c, &err);
  }
  if (!femu_ps_registry_create_subscription(c->svc->reg, &config, &err)) return fail_core(c, &err);
  femu_ps_subscription_config_t stored;
  if (!femu_ps_registry_get_subscription(c->svc->reg, name, &stored, &err)) return fail_core(c, &err);
  femu_ps_jv_t *response = subscription_jv(c, &stored);
  if (response == NULL) return fail_oom(c);
  if (stored.push_endpoint.len > 0U && c->strict && !add_push_version(c, response)) return fail_oom(c);
  femu_ps_service_retry_dead_letters(c->svc, c->at);
  c->result = response;
  return true;
}

static bool update_subscription(rest_ctx_t *c, femu_slice_t name, jval_t *body) {
  jval_t *update = jfield(c, body, "subscription");
  if (update == NULL && c->query_mask.kind == FEMU_JSON_STRING) update = body;
  if (update == NULL || update->kind != FEMU_JSON_OBJECT) return fail_invalid(c, "update requires a subscription object");
  if (!reject_duplicates(c, "subscription", update)) return false;
  jval_t *body_name = jfield(c, update, "name");
  if (!is_null(body_name)) {
    if (body_name->kind != FEMU_JSON_STRING) return fail_invalid(c, "subscription.name must be a string");
    if (!slice_eq(body_name->u.str_val, name)) return fail_invalid(c, "subscription.name must match the request path");
  }
  jval_t *mask = c->query_mask.kind == FEMU_JSON_STRING ? &c->query_mask : jfield(c, body, "updateMask");
  if (mask == NULL || mask->kind != FEMU_JSON_STRING) {
    return fail_invalid(c, "updateMask must be a comma-separated string");
  }
  femu_slice_t text = mask->u.str_val;
  if (text.len == 0U) {
    return fail_invalid(c, "The update_mask in the UpdateSubscriptionRequest must be set, and must contain a non-empty "
                           "paths list.");
  }
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  femu_ps_subscription_update_t change;
  memset(&change, 0, sizeof(change));
  static const char *const k_paths[] = {
      "ack_deadline_seconds", "push_config", "labels", "retain_acked_messages", "message_retention_duration",
      "expiration_policy", "retry_policy", "dead_letter_policy",
      "bigquery_config", "cloud_storage_config", "bigtable_config", "message_transforms", "tags", "detached",
      "enable_exactly_once_delivery", "topic_message_retention_duration", "analytics_hub_subscription_info", "state"};
  enum { first_option = 8, path_count = sizeof(k_paths) / sizeof(k_paths[0]) };
  bool selected[path_count] = {false};
  size_t start = 0U;
  for (;;) {
    size_t end = femu_ps_byte_end(text.ptr, text.len, start, ',');
    femu_slice_t path = snake_case(&c->arena, femu_slice_from_bytes(text.ptr + start, end - start));
    if (end != start && !path.ptr) return fail_oom(c);
    size_t k = 0U;
    while (k < path_count && !cstr_eq(path, k_paths[k])) k++;
    if (k < path_count) selected[k] = true;
    else if (!femu_ps_pb_validate_subscription_update_path(path, &err)) return fail_core(c, &err);
    if (end == text.len) break;
    start = end + 1U;
  }
  /* Validate selected option values only after every mask path has passed validation. */
  for (size_t k = first_option; k < path_count; k++) {
    if (!selected[k]) continue;
    femu_slice_t field = femu_slice_from_cstr(k_paths[k]);
    for (size_t i = 0U; i < update->u.object_val.count; i++) {
      const femu_json_member_t *member = &update->u.object_val.members[i];
      if (femu_ps_snake_equals(member->key.ptr, member->key.len, field.ptr, field.len) &&
          !supported_subscription_field(field, member->value, true))
        return fail_unimplemented(c, "unsupported subscription option");
    }
  }
  if (selected[0]) {
    change.set_ack_deadline = true;
    if (!parse_ack_deadline(c, jfield(c, update, "ackDeadlineSeconds"), &change.ack_deadline_seconds)) return false;
  }
  if (selected[1]) {
    change.set_push_config = true;
    jval_t *push = jfield(c, update, "pushConfig");
    if (!is_null(push) &&
        !parse_push_config(c, push, &change.push_endpoint, &change.push_attributes, &change.push_attribute_count, &change.wrapper_mode)) {
      return false;
    }
  }
  if (selected[2]) {
    change.set_labels = true;
    femu_ps_attr_t *labels;
    if (!object_strings(c, update, "labels", &labels, &change.label_count)) return false;
    change.labels = labels;
  }
  if (selected[3]) {
    change.set_retain_acked_messages = true;
    if (!parse_bool_field(c, update, "retainAckedMessages", &change.retain_acked_messages)) return false;
  }
  if (selected[4]) {
    change.set_message_retention = true;
    jval_t *v = jfield(c, update, "messageRetentionDuration");
    change.has_message_retention = !is_null(v);
    if (!is_null(v) && !parse_duration(c, v, &change.message_retention)) return false;
  }
  if (selected[5]) {
    change.set_expiration_policy = true;
    jval_t *v = jfield(c, update, "expirationPolicy");
    change.has_expiration_policy = !is_null(v);
    if (!is_null(v) && !parse_expiration_policy(c, v, &change.has_expiration_ttl, &change.expiration_ttl)) return false;
  }
  if (selected[6]) {
    change.set_retry_policy = true;
    jval_t *v = jfield(c, update, "retryPolicy");
    change.has_retry_policy = !is_null(v);
    if (!is_null(v) && !parse_retry_policy(c, v, &change.retry_minimum_backoff, &change.retry_maximum_backoff)) {
      return false;
    }
  }
  if (selected[7]) {
    change.set_dead_letter_policy = true;
    jval_t *v = jfield(c, update, "deadLetterPolicy");
    change.has_dead_letter_policy = !is_null(v);
    if (!is_null(v) && !parse_dead_letter_policy(c, v, &change.dead_letter_topic, &change.max_delivery_attempts)) {
      return false;
    }
  }
  if (c->strict && change.set_ack_deadline) {
    if (!femu_ps_pb_validate_strict_ack_deadline(femu_ps_ack_i32(change.ack_deadline_seconds), &err)) {
      return fail_core(c, &err);
    }
  }
  femu_ps_subscription_config_t current;
  if (!femu_ps_registry_get_subscription(c->svc->reg, name, &current, &err)) return fail_core(c, &err);
  if (!femu_ps_registry_update_subscription(c->svc->reg, name, &change, c->strict, &err)) return fail_core(c, &err);
  femu_ps_service_after_mode_change(c->svc, name, c->at);
  return reply_subscription(c, name, c->strict);
}

/* `pull` (rest.rs:1537). */
static bool pull(rest_ctx_t *c, femu_slice_t subscription, jval_t *body) {
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  femu_ps_subscription_config_t config;
  size_t max = 100U;
  if (c->strict) {
    if (!femu_ps_registry_get_subscription(c->svc->reg, subscription, &config, &err)) return fail_core(c, &err);
    if (config.push_endpoint.len > 0U) {
      return fail_status(c, 400U, "FAILED_PRECONDITION", "This method is not supported for this subscription type.");
    }
    jval_t *v = jfield(c, body, "maxMessages");
    int64_t requested = 0;
    if (v != NULL && !as_i64(v, &requested)) return fail_invalid(c, "maxMessages must be an integer");
    if (!femu_ps_admit_max_messages(requested, &max, &err)) return fail_core(c, &err);
  } else {
    jval_t *v = jfield(c, body, "maxMessages");
    if (v != NULL && !parse_usize(c, v, &max)) return false;
    if (!femu_ps_registry_get_subscription(c->svc->reg, subscription, &config, &err)) return fail_core(c, &err);
  }
  jval_t *immediately = jfield(c, body, "returnImmediately");
  bool return_immediately = immediately != NULL && immediately->kind == FEMU_JSON_BOOL && immediately->u.bool_val;
  femu_ps_pull_result_t result;
  femu_ps_pull_result_init(&result);
  bool report = false;
  if (!femu_ps_service_pull(c->svc, subscription, max, c->strict, c->at, &result, &report, &err)) {
    femu_ps_pull_result_free(&result);
    return fail_core(c, &err);
  }
  femu_ps_jv_t *response = femu_ps_jv_obj(&c->arena);
  bool ok = response != NULL;
  if (ok && result.received_count > 0U) {
    femu_ps_jv_t *list = femu_ps_jv_arr(&c->arena);
    for (size_t i = 0U; i < result.received_count && ok; i++) {
      ok = femu_ps_jv_push(list, received_jv(c, &result.received[i], report));
    }
    ok = ok && femu_ps_jv_put(response, "receivedMessages", list);
  }
  c->may_wait = femu_ps_pull_may_wait(c->strict, return_immediately, result.received_count);
  femu_ps_pull_result_free(&result);
  if (!ok) return fail_oom(c);
  c->result = response;
  return true;
}

static bool acknowledge(rest_ctx_t *c, femu_slice_t subscription, jval_t *body) {
  femu_slice_t *ids;
  size_t count;
  if (!string_array(c, body, "ackIds", &ids, &count)) return false;
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  if (c->strict) {
    uint64_t slots = 0U;
    femu_slice_t *decoded =
        femu_ps_slots_plus_one(count, &slots) ? (femu_slice_t *)femu_arena_calloc(&c->arena, (size_t)slots, sizeof(femu_slice_t)) : NULL;
    if (decoded == NULL) return fail_oom(c);
    if (!femu_ps_admit_ack_ids(&c->arena, ids, count, decoded, &err)) return fail_core(c, &err);
    ids = decoded;
  }
  if (!femu_ps_service_acknowledge(c->svc, subscription, ids, count, c->at, &err)) return fail_core(c, &err);
  return reply_empty(c);
}

static bool modify_ack_deadline(rest_ctx_t *c, femu_slice_t subscription, jval_t *body) {
  femu_slice_t *ids;
  size_t count;
  if (!string_array(c, body, "ackIds", &ids, &count)) return false;
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  uint32_t seconds = 0U;
  if (c->strict) {
    uint64_t slots = 0U;
    femu_slice_t *decoded =
        femu_ps_slots_plus_one(count, &slots) ? (femu_slice_t *)femu_arena_calloc(&c->arena, (size_t)slots, sizeof(femu_slice_t)) : NULL;
    if (decoded == NULL) return fail_oom(c);
    if (!femu_ps_admit_ack_ids(&c->arena, ids, count, decoded, &err)) return fail_core(c, &err);
    ids = decoded;
    jval_t *v = jfield(c, body, "ackDeadlineSeconds");
    int64_t requested = 0;
    if (v != NULL && !as_i64(v, &requested)) return fail_invalid(c, "ackDeadlineSeconds must be an integer");
    if (!femu_ps_admit_ack_deadline(requested, &seconds, &err)) return fail_core(c, &err);
  } else {
    jval_t *v = jfield(c, body, "ackDeadlineSeconds");
    if (v == NULL) return fail_invalid(c, "modifyAckDeadline requires ackDeadlineSeconds");
    if (!parse_u32(c, v, &seconds)) return false;
  }
  if (!femu_ps_service_modify_ack_deadline(c->svc, subscription, ids, count, seconds, c->at, &err)) {
    return fail_core(c, &err);
  }
  return reply_empty(c);
}

/* `seek_conflicting_target`: the last of `time` and `snapshot` among the top-level keys, in the order the body spells
 * them (the parsed object is sorted, so this reads the raw text). */
static bool seek_conflicting_target(rest_ctx_t *c, femu_slice_t raw, const char **conflict) {
  *conflict = NULL;
  size_t i = femu_json_skip_ws(raw.ptr, raw.len, 0U);
  if (i >= raw.len || raw.ptr[i] != '{') return fail_invalid(c, "seek target order could not be read");
  i++;
  for (;;) {
    i = femu_json_skip_ws(raw.ptr, raw.len, i);
    if (i < raw.len && raw.ptr[i] == '}') break;
    /* A key: one JSON string, parsed on its own. */
    if (i >= raw.len || raw.ptr[i] != '"') return fail_invalid(c, "seek target order could not be read");
    size_t end = femu_ps_json_string_end(raw.ptr, raw.len, i + 1U);
    if (end >= raw.len) return fail_invalid(c, "seek target order could not be read");
    femu_json_val_t key;
    if (femu_json_parse(femu_slice_from_bytes(raw.ptr + i, end + 1U - i), &c->arena, &key) != FEMU_JSON_OK ||
        key.kind != FEMU_JSON_STRING) {
      return fail_invalid(c, "seek target order could not be read");
    }
    i = femu_json_skip_ws(raw.ptr, raw.len, end + 1U);
    if (i >= raw.len || raw.ptr[i] != ':') return fail_invalid(c, "seek target order could not be read");
    /* The value: the shortest prefix that parses as one JSON value. */
    size_t value_start = femu_json_skip_ws(raw.ptr, raw.len, i + 1U);
    size_t j = femu_ps_json_value_end(raw.ptr, raw.len, value_start);
    femu_json_val_t value;
    if (j <= value_start ||
        femu_json_parse(femu_slice_from_bytes(raw.ptr + value_start, j - value_start), &c->arena, &value) !=
            FEMU_JSON_OK) {
      return fail_invalid(c, "seek target order could not be read");
    }
    if (cstr_eq(key.u.str_val, "time")) *conflict = "time";
    if (cstr_eq(key.u.str_val, "snapshot")) *conflict = "snapshot";
    i = femu_json_skip_ws(raw.ptr, raw.len, j);
    if (i < raw.len && raw.ptr[i] == ',') {
      i++;
      continue;
    }
    break;
  }
  return *conflict != NULL || fail_invalid(c, "seek target order could not be read");
}

static bool seek(rest_ctx_t *c, femu_slice_t subscription, jval_t *body, femu_slice_t raw) {
  jval_t *snapshot = jfield(c, body, "snapshot");
  jval_t *time = jfield(c, body, "time");
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  uint8_t target = femu_ps_seek_target(snapshot != NULL, time != NULL, c->strict);
  if (target == FEMU_PS_SEEK_CONFLICT) return fail_invalid(c, "seek takes either a time or a snapshot");
  if (target == FEMU_PS_SEEK_CONFLICT_STRICT) {
    const char *conflict;
    if (!seek_conflicting_target(c, raw, &conflict)) return false;
    char first[160], root[160];
    femu_google_format(first, sizeof(first), FEMU_GOOGLE_ONEOF, NULL, "target", FEMU_GOOGLE_LITERAL, femu_slice_from_cstr(conflict));
    femu_google_format(root, sizeof(root), FEMU_GOOGLE_ROOT, NULL, NULL, FEMU_GOOGLE_RAW, femu_slice_from_cstr("subscription"));
    bool second = strcmp(conflict, "time") == 0 || jfield(c, body, "subscription") != NULL;
    fail_invalid(c, "");
    femu_ps_buf_str(&c->error.message, first);
    if (second) {
      femu_ps_buf_str(&c->error.message, "\n");
      femu_ps_buf_str(&c->error.message, root);
    }
    femu_ps_jv_t *details = femu_ps_jv_arr(&c->arena);
    femu_ps_jv_t *detail = femu_ps_jv_obj(&c->arena);
    femu_ps_jv_t *violations = femu_ps_jv_arr(&c->arena);
    femu_ps_jv_t *v1 = femu_ps_jv_obj(&c->arena);
    bool ok = femu_ps_jv_put(v1, "description", str_of(c, first, strlen(first))) && femu_ps_jv_push(violations, v1);
    if (ok && second) {
      femu_ps_jv_t *v2 = femu_ps_jv_obj(&c->arena);
      ok = femu_ps_jv_put(v2, "description", str_of(c, root, strlen(root))) && femu_ps_jv_push(violations, v2);
    }
    ok = ok && femu_ps_jv_put(detail, "@type", femu_ps_jv_cstr(&c->arena, "type.googleapis.com/google.rpc.BadRequest")) &&
         femu_ps_jv_put(detail, "fieldViolations", violations) && femu_ps_jv_push(details, detail);
    if (!ok) return fail_oom(c);
    c->error.details = details;
    return false;
  }
  if (target == FEMU_PS_SEEK_SNAPSHOT) {
    if (snapshot->kind != FEMU_JSON_STRING) return fail_invalid(c, "seek snapshot must be a string");
    if (!femu_ps_service_seek_to_snapshot(c->svc, subscription, snapshot->u.str_val, c->at, &err)) {
      return fail_core(c, &err);
    }
    return reply_empty(c);
  }
  if (target == FEMU_PS_SEEK_TIME) {
    if (time->kind != FEMU_JSON_STRING) return fail_invalid(c, "seek time must be an RFC 3339 string");
    femu_i128_t instant;
    size_t offset = 0U;
    if (femu_parse_rfc3339(time->u.str_val, &instant, &offset) != FEMU_CLOCK_OK) {
      return fail_invalid(c, "seek time must be an RFC 3339 string");
    }
    /* The broker keeps i64 nanoseconds; an instant past its range saturates (it is past every stored stamp). */
    int64_t nanos = femu_ps_i128_clamp(instant.hi, instant.lo);
    if (!femu_ps_service_seek_to_time(c->svc, subscription, nanos, c->at, &err)) return fail_core(c, &err);
    return reply_empty(c);
  }
  return fail_invalid(c, femu_ps_missing_seek_target(c->strict));
}

static bool modify_push_config(rest_ctx_t *c, femu_slice_t subscription, jval_t *body) {
  femu_slice_t endpoint = femu_slice_from_bytes(NULL, 0U);
  const femu_ps_attr_t *attrs = NULL;
  size_t attr_count = 0U;
  jval_t *push = jfield(c, body, "pushConfig");
  femu_ps_subscription_update_t change = {.set_push_config = true};
  if (!is_null(push) && !parse_push_config(c, push, &endpoint, &attrs, &attr_count, &change.wrapper_mode)) return false;
  change.push_endpoint = endpoint;
  change.push_attributes = attrs;
  change.push_attribute_count = attr_count;
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  femu_ps_subscription_config_t config;
  if (!femu_ps_registry_get_subscription(c->svc->reg, subscription, &config, &err)) return fail_core(c, &err);
  if (!femu_ps_registry_update_subscription(c->svc->reg, subscription, &change, false, &err)) {
    return fail_core(c, &err);
  }
  femu_ps_service_after_mode_change(c->svc, subscription, c->at);
  return reply_empty(c);
}

static bool dispatch_subscription(rest_ctx_t *c, femu_slice_t method, const femu_slice_t *parts, size_t n,
                                  femu_slice_t project, femu_slice_t query, jval_t *body, femu_slice_t raw) {
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  uint8_t verb = http_method(method);
  uint8_t route = femu_ps_collection_route(verb, n, 0U);
  if (route == FEMU_PS_COLL_METHOD) return fail_method(c);
  if (route == FEMU_PS_COLL_LIST) {
    femu_ps_names_t names = {NULL, 0U};
    if (!femu_ps_registry_list_subscriptions(c->svc->reg, project, &names)) return fail_oom(c);
    c->schema = FEMU_PS_SCHEMA_SUBSCRIPTIONS;
    femu_slice_t context = full_name(c, project, "subscriptions", femu_slice_from_bytes(NULL, 0U));
    context.len--;
    bool ok = paged_names(c, "subscriptions", context, names.items, names.count, query, render_subscription);
    femu_ps_names_free(&names);
    return ok;
  }
  if (route != FEMU_PS_COLL_LEAF) return fail_route(c, "invalid subscription resource path");
  femu_slice_t id;
  size_t colon;
  femu_slice_t operation = leaf_operation(parts[0], &id, &colon);
  bool has_operation = colon < parts[0].len;
  uint8_t op = has_operation ? operation_code(operation) : FEMU_PS_OP_OTHER;
  femu_slice_t name;
  if (!resource_name(c, false, project, id, &name)) return false;
  c->schema = op == FEMU_PS_OP_PULL ? FEMU_PS_SCHEMA_PULL : FEMU_PS_SCHEMA_SUBSCRIPTION;
  switch (femu_ps_subscription_action(verb, has_operation, op)) {
    case FEMU_PS_ACT_CREATE: return create_subscription(c, name, body);
    case FEMU_PS_ACT_GET: {
      femu_ps_subscription_config_t config;
      if (!femu_ps_registry_get_subscription(c->svc->reg, name, &config, &err)) return fail_resource_get(c, &err, id);
      c->result = subscription_jv(c, &config);
      return c->result != NULL || fail_oom(c);
    }
    case FEMU_PS_ACT_UPDATE: return patch_mask(c, query, body) && update_subscription(c, name, body);
    case FEMU_PS_ACT_DELETE:
      if (!femu_ps_registry_delete_subscription(c->svc->reg, name, &err)) return fail_core(c, &err);
      femu_ps_service_retry_dead_letters(c->svc, c->at);
      return reply_empty(c);
    case FEMU_PS_ACT_PULL: return pull(c, name, body);
    case FEMU_PS_ACT_ACKNOWLEDGE: return acknowledge(c, name, body);
    case FEMU_PS_ACT_MODIFY_ACK_DEADLINE: return modify_ack_deadline(c, name, body);
    case FEMU_PS_ACT_MODIFY_PUSH_CONFIG: return modify_push_config(c, name, body);
    case FEMU_PS_ACT_SEEK: return seek(c, name, body, raw);
    default: return fail_method(c);
  }
}

/* --- Snapshots --- */

static bool dispatch_snapshot(rest_ctx_t *c, femu_slice_t method, const femu_slice_t *parts, size_t n,
                              femu_slice_t project, femu_slice_t query, jval_t *body) {
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  c->schema = FEMU_PS_SCHEMA_SNAPSHOT;
  uint8_t verb = http_method(method);
  uint8_t route = femu_ps_collection_route(verb, n, 0U);
  if (route == FEMU_PS_COLL_METHOD) return fail_method(c);
  if (route == FEMU_PS_COLL_LIST) {
    femu_ps_names_t names = {NULL, 0U};
    if (!femu_ps_registry_list_snapshots(c->svc->reg, project, c->at.logical, &names)) return fail_oom(c);
    c->schema = FEMU_PS_SCHEMA_SNAPSHOTS;
    femu_slice_t context = full_name(c, project, "snapshots", femu_slice_from_bytes(NULL, 0U));
    context.len--;
    bool ok = paged_names(c, "snapshots", context, names.items, names.count, query, render_snapshot);
    femu_ps_names_free(&names);
    return ok;
  }
  if (route != FEMU_PS_COLL_LEAF) return fail_route(c, "invalid snapshot resource path");
  femu_slice_t id;
  size_t colon;
  (void)leaf_operation(parts[0], &id, &colon);
  bool has_operation = colon < parts[0].len;
  femu_slice_t name = full_name(c, project, "snapshots", id);
  if (name.len == 0U) return fail_oom(c);
  femu_ps_snapshot_t view;
  switch (femu_ps_snapshot_action(verb, has_operation)) {
    case FEMU_PS_ACT_CREATE: {
      if (body->kind != FEMU_JSON_OBJECT) return fail_invalid(c, "snapshot request must be an object");
      if (!reject_duplicates(c, "snapshot", body)) return false;
      for (size_t i = 0U; i < body->u.object_val.count; i++) {
        femu_slice_t key = body->u.object_val.members[i].key;
        femu_slice_t field = snake_case(&c->arena, key);
        if (cstr_eq(field, "name") || cstr_eq(field, "subscription") || cstr_eq(field, "labels")) continue;
        if (cstr_eq(field, "topic") || cstr_eq(field, "expire_time") || cstr_eq(field, "tags")) {
          fail_unimplemented(c, "snapshot.");
          femu_ps_buf_slice(&c->error.message, field);
          femu_ps_buf_str(&c->error.message, " is not supported by the Pub/Sub emulator");
          return false;
        }
        return fail_invalid3(c, "unknown snapshot field ", key, "");
      }
      jval_t *body_name = jfield(c, body, "name");
      if (body_name != NULL) {
        if (body_name->kind != FEMU_JSON_STRING) return fail_invalid(c, "snapshot.name must be a string");
        if (!slice_eq(body_name->u.str_val, name)) return fail_invalid(c, "snapshot.name must match the request path");
      }
      femu_slice_t subscription;
      if (!string_field(c, body, "subscription", &subscription)) return false;
      femu_ps_name_t parsed;
      if (!femu_ps_subscription_name_parse(subscription, &parsed, &err)) return fail_core(c, &err);
      femu_ps_attr_t *labels;
      size_t label_count;
      if (!object_strings(c, body, "labels", &labels, &label_count)) return false;
      if (!femu_ps_create_snapshot(c->svc->reg, name, subscription, labels, label_count, c->at.logical, &view, &err)) {
        femu_ps_pb_snapshot_creation_error(name, c->strict, &err);
        return fail_core(c, &err);
      }
      c->result = snapshot_jv(c, &view);
      return c->result != NULL || fail_oom(c);
    }
    case FEMU_PS_ACT_GET:
      if (!femu_ps_registry_get_snapshot(c->svc->reg, name, c->at.logical, &view, &err)) return fail_core(c, &err);
      c->result = snapshot_jv(c, &view);
      return c->result != NULL || fail_oom(c);
    case FEMU_PS_ACT_DELETE:
      if (!femu_ps_registry_delete_snapshot(c->svc->reg, name, c->at.logical, &err)) return fail_core(c, &err);
      return reply_empty(c);
    default: return fail_method(c);
  }
}

/* --- Dispatch --- */

#define MAX_PARTS 16U

static bool schema_rest(rest_ctx_t *c, femu_slice_t method, femu_slice_t path, femu_slice_t project,
                        femu_slice_t collection, bool single, femu_slice_t query, jval_t *body) {
  ps_request q = {.project = project};
  if (single) {
    if (!cstr_eq(collection, "schemas")) return fail_route(c, "Invalid schema path");
    q.name = femu_slice_from_bytes(path.ptr + 4, path.len - 4);
    if (cstr_eq(method, "GET")) q.action = SC_GET;
    else if (cstr_eq(method, "DELETE")) q.action = SC_DELETE;
    else return fail_route(c, "Invalid schema method");
  } else if (cstr_eq(method, "POST")) {
    q.action = cstr_eq(collection, "schemas") ? SC_CREATE :
               cstr_eq(collection, "schemas:validate") ? SC_VALIDATE : SC_MESSAGE;
  } else if (cstr_eq(method, "GET") && cstr_eq(collection, "schemas")) {
    q.action = SC_LIST;
    if (!page_parameters(c, query, &q.size, &q.token)) return false;
  } else return fail_route(c, "Invalid schema method");
  q.full = q.action == SC_GET;
  size_t at = 0;
  femu_slice_t key, value;
  while (next_pair(query, &at, &key, &value)) {
    if (cstr_eq(key, "schemaId") || cstr_eq(key, "schema_id")) {
      if (!decode_query(c, value, &q.id)) return false;
    } else if (cstr_eq(key, "view")) {
      if (cstr_eq(value, "SCHEMA_VIEW_UNSPECIFIED") || cstr_eq(value, "0")) {
        q.full = q.action == SC_GET;
        continue;
      }
      q.full = cstr_eq(value, "FULL");
      if (!q.full && !cstr_eq(value, "BASIC")) return fail_invalid(c, "Invalid schema view");
    }
  }
  if (q.action == SC_MESSAGE) {
    femu_slice_t data, enc;
    if (!string_field(c, body, "encoding", &enc)) return false;
    q.encoding = cstr_eq(enc, "JSON") ? 1 : cstr_eq(enc, "BINARY") ? 2 : 0;
    jval_t *m = jfield(c, body, "message");
    if (!m || m->kind != FEMU_JSON_STRING) return fail_invalid(c, "Invalid message");
    data = m->u.str_val;
    femu_ps_buf_t why;
    femu_ps_buf_init(&why);
    bool ok = femu_ps_base64_std_decode(&c->arena, data, &q.message, &why);
    femu_ps_buf_free(&why);
    if (!ok) return fail_invalid(c, "Invalid base64 message");
    if (jfield(c, body, "name") && !string_field(c, body, "name", &q.name)) return false;
    if (q.name.len && jfield(c, body, "schema")) return fail_invalid(c, "Specify only one schema");
  }
  if (q.action == SC_CREATE || q.action == SC_VALIDATE || (q.action == SC_MESSAGE && !q.name.len)) {
    jval_t *schema = q.action == SC_CREATE ? body : jfield(c, body, "schema");
    femu_slice_t type;
    if (!string_field(c, schema, "type", &type) || !string_field(c, schema, "definition", &q.definition)) return false;
    q.type = cstr_eq(type, "PROTOCOL_BUFFER") ? 1 : cstr_eq(type, "AVRO") ? 2 : 0;
  }
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  ps_result r;
  if (!femu_ps_schema_call(c->svc->reg, q, c->at.logical, &r, &err)) return fail_core(c, &err);
  femu_arena_t *a = &c->arena;
  c->result = femu_ps_jv_obj(a);
  if (!c->result) return fail_oom(c);
  femu_ps_jv_t *list = NULL;
  if (q.action == SC_LIST) {
    list = femu_ps_jv_arr(a);
    if (!femu_ps_jv_put(c->result, "schemas", list) ||
        (r.token.len && !femu_ps_jv_put(c->result, "nextPageToken", femu_ps_jv_str(a, r.token)))) return fail_oom(c);
  }
  ps_schema *s = r.first;
  for (size_t i = 0; i < r.count; i++, s = s->next) {
    femu_ps_jv_t *m = list ? femu_ps_jv_obj(a) : c->result;
    if ((list && !femu_ps_jv_push(list, m)) ||
        !femu_ps_jv_put(m, "name", femu_ps_jv_str(a, s->name)) ||
        !femu_ps_jv_put(m, "type", femu_ps_jv_cstr(a, s->type == 1 ? "PROTOCOL_BUFFER" : "AVRO")) ||
        !femu_ps_jv_put(m, "revisionId", femu_ps_jv_str(a, s->revision)) ||
        !femu_ps_jv_put(m, "revisionCreateTime", timestamp_jv(c, s->created)) ||
        ((q.full || q.action == SC_CREATE) && !femu_ps_jv_put(m, "definition", femu_ps_jv_str(a, s->definition))))
      return fail_oom(c);
  }
  return true;
}

static bool dispatch(rest_ctx_t *c, femu_slice_t method, femu_slice_t path, femu_slice_t query, jval_t *body,
                     femu_slice_t raw) {
  if (!femu_ps_starts_with(path.ptr, path.len, (const uint8_t *)"/v1/", 4U)) {
    return fail_route(c, "Pub/Sub REST paths must start with /v1/");
  }
  femu_slice_t parts[MAX_PARTS];
  size_t n = 0U;
  size_t start = 4U;
  bool too_many = false;
  for (;;) {
    size_t end = femu_ps_byte_end(path.ptr, path.len, start, '/');
    if (n < MAX_PARTS) {
      parts[n++] = femu_slice_from_bytes(path.ptr + start, end - start);
    } else {
      too_many = true;
    }
    if (end == path.len) break;
    start = end + 1U;
  }
  if ((n == 3 || n == 4) && cstr_eq(parts[0], "projects") &&
      (cstr_eq(parts[2], "schemas") || cstr_eq(parts[2], "schemas:validate") || cstr_eq(parts[2], "schemas:validateMessage")))
    return schema_rest(c, method, path, parts[1], parts[2], n == 4, query, body);
  uint8_t collection = 0U;
  if (n >= 3U && cstr_eq(parts[2], "topics")) collection = FEMU_PS_COLLECTION_TOPICS;
  if (n >= 3U && cstr_eq(parts[2], "subscriptions")) collection = FEMU_PS_COLLECTION_SUBSCRIPTIONS;
  if (n >= 3U && cstr_eq(parts[2], "snapshots")) collection = FEMU_PS_COLLECTION_SNAPSHOTS;
  femu_slice_t id = femu_slice_from_bytes(NULL, 0U), operation = femu_slice_from_bytes(NULL, 0U);
  size_t colon = 0U;
  uint8_t op = FEMU_PS_OP_OTHER;
  if (n >= 4U) {
    operation = leaf_operation(parts[3], &id, &colon);
    if (colon < parts[3].len) op = operation_code(operation);
  }
  uint8_t route = femu_ps_rest_route(n, too_many, cstr_eq(parts[0], "projects"), n >= 2U ? parts[1].len : 0U,
                                     collection, op);
  if (route == FEMU_PS_ROUTE_BAD_PATH) return fail_route(c, "invalid Pub/Sub REST resource path");
  if (route == FEMU_PS_ROUTE_IAM) {
    femu_slice_t resource;
    if (!resource_name(c, collection == FEMU_PS_COLLECTION_TOPICS, parts[1], id, &resource)) return false;
    return resource_policy(c, method, operation, resource, query, body);
  }
  /* Rust's split keeps every segment; past MAX_PARTS the count only needs to exceed every route's. */
  size_t rest = femu_ps_route_rest(n, too_many);
  if (route == FEMU_PS_ROUTE_TOPICS) return dispatch_topic(c, method, parts + 3U, rest, parts[1], query, body);
  if (route == FEMU_PS_ROUTE_SUBSCRIPTIONS) {
    return dispatch_subscription(c, method, parts + 3U, rest, parts[1], query, body, raw);
  }
  if (route == FEMU_PS_ROUTE_SNAPSHOTS) return dispatch_snapshot(c, method, parts + 3U, rest, parts[1], query, body);
  return fail_route(c, "unknown Pub/Sub REST resource");
}

/* --- Authentication --- */

/* `alternate_credential_present` without the header half: a query parameter named `access_token` or `key`. */
static bool query_credential(femu_slice_t query) {
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 256U)) return false;
  bool found = false;
  size_t at = 0U;
  while (!found && at < query.len) {
    size_t start = at;
    size_t end = femu_ps_byte_end(query.ptr, query.len, start, '&');
    at = end + 1U;
    size_t eq = femu_ps_byte_end(query.ptr, end, start, '=');
    femu_slice_t name;
    if (femu_ps_decode_query(&arena, femu_slice_from_bytes(query.ptr + start, eq - start), &name)) {
      found = cstr_eq(name, "access_token") || cstr_eq(name, "key");
    }
  }
  femu_arena_destroy(&arena);
  return found;
}

femu_ps_auth_t femu_ps_authenticate(const femu_ps_service_t *svc, const femu_slice_t *authorization,
                                    size_t authorization_count, bool api_key, femu_slice_t query) {
  _Static_assert(FEMU_PS_AUTH_ACCEPTED == FEMU_PS_AUTH_CODE_ACCEPTED && FEMU_PS_AUTH_MISSING == FEMU_PS_AUTH_CODE_MISSING &&
                     FEMU_PS_AUTH_INVALID == FEMU_PS_AUTH_CODE_INVALID,
                 "the outcomes femu_ps_auth_outcome answers");
  bool alternate = svc->strict && (api_key || query_credential(query));
  const char *token = svc->local_bearer_token;
  /* The bearer comparison runs only for one authorization value and no alternate credential, in constant time. */
  bool matched = svc->strict && token != NULL && token[0] != '\0' && !alternate && authorization_count == 1U &&
                 femu_ps_bearer_matches(authorization[0].ptr, authorization[0].len, (const uint8_t *)token, strlen(token));
  return (femu_ps_auth_t)femu_ps_auth_outcome(svc->strict, alternate, authorization_count, token != NULL, matched);
}

/* `recorded_auth_method`: the topic routes production names in its `ErrorInfo`. */
static const char *recorded_auth_method(femu_slice_t method, femu_slice_t path) {
  static const char k_prefix[] = "/v1/projects/";
  if (!femu_ps_starts_with(path.ptr, path.len, (const uint8_t *)k_prefix, sizeof(k_prefix) - 1U)) return NULL;
  femu_slice_t rest = femu_slice_from_bytes(path.ptr + sizeof(k_prefix) - 1U, path.len - (sizeof(k_prefix) - 1U));
  size_t slash = femu_ps_byte_end(rest.ptr, rest.len, 0U, '/');
  if (slash == 0U || slash >= rest.len) return NULL;
  femu_slice_t resource = femu_slice_from_bytes(rest.ptr + slash + 1U, rest.len - slash - 1U);
  if (!femu_ps_starts_with(resource.ptr, resource.len, (const uint8_t *)"topics/", 7U)) return NULL;
  femu_slice_t leaf = femu_slice_from_bytes(resource.ptr + 7U, resource.len - 7U);
  if (leaf.len == 0U) return NULL;
  if (femu_ps_byte_end(leaf.ptr, leaf.len, 0U, '/') != leaf.len) return NULL;
  femu_slice_t id;
  size_t colon;
  femu_slice_t operation = leaf_operation(leaf, &id, &colon);
  uint8_t op = colon < leaf.len && cstr_eq(operation, "publish") ? FEMU_PS_OP_PUBLISH : FEMU_PS_OP_OTHER;
  switch (femu_ps_recorded_method(http_method(method), colon, leaf.len, op)) {
    case 1U: return "GetTopic";
    case 2U: return "CreateTopic";
    case 3U: return "Publish";
    default: return NULL;
  }
}

/* --- Answers --- */

void femu_ps_rest_reply_init(femu_ps_rest_reply_t *reply) {
  memset(reply, 0, sizeof(*reply));
  femu_ps_buf_init(&reply->body);
}

void femu_ps_rest_reply_free(femu_ps_rest_reply_t *reply) {
  femu_ps_buf_free(&reply->body);
  memset(reply, 0, sizeof(*reply));
}

/* `error_response`. */
static void error_reply(rest_ctx_t *c, femu_ps_rest_reply_t *reply) {
  femu_arena_t *a = &c->arena;
  femu_ps_jv_t *envelope = femu_ps_jv_obj(a);
  femu_ps_jv_t *error = femu_ps_jv_obj(a);
  bool ok = femu_ps_jv_put(error, "code", femu_ps_jv_int(a, c->error.status)) &&
            femu_ps_jv_put(error, "status", femu_ps_jv_cstr(a, c->error.code)) &&
            femu_ps_jv_put(error, "message",
                           str_of(c, c->error.message.ptr != NULL ? c->error.message.ptr : "", c->error.message.len));
  if (ok && c->error.details != NULL) ok = femu_ps_jv_put(error, "details", c->error.details);
  ok = ok && femu_ps_jv_put(envelope, "error", error);
  reply->status = c->error.status;
  reply->content_type = REST_JSON_TYPE;
  femu_ps_buf_free(&reply->body);
  femu_ps_buf_init(&reply->body);
  if (!ok || !femu_ps_jv_write(envelope, c->strict, FEMU_PS_SCHEMA_ERROR_ENVELOPE, &reply->body)) {
    femu_ps_buf_free(&reply->body);
    femu_ps_buf_init(&reply->body);
    reply->status = 500U;
  }
}

/* `filter_error_details`: strict adds production's `ErrorInfo` to a filter syntax error. */
static void filter_error_details(rest_ctx_t *c) {
  static const char k_prefix[] = "Invalid filter expression: failed to parse (syntax error at line ";
  femu_slice_t m = femu_slice_from_bytes((const uint8_t *)c->error.message.ptr, c->error.message.len);
  size_t plen = sizeof(k_prefix) - 1U;
  if (m.len < plen || memcmp(m.ptr, k_prefix, plen) != 0) return;
  size_t i = femu_ps_digits_end(m.ptr, m.len, plen);
  femu_slice_t line = femu_slice_from_bytes(m.ptr + plen, i - plen);
  if (!femu_ps_starts_with(m.ptr + i, m.len - i, (const uint8_t *)", column ", 9U)) return;
  size_t column_start = i + 9U;
  i = femu_ps_digits_end(m.ptr, m.len, column_start);
  femu_slice_t column = femu_slice_from_bytes(m.ptr + column_start, i - column_start);
  if (!femu_ps_starts_with(m.ptr + i, m.len - i, (const uint8_t *)", token '", 9U)) return;
  i += 9U;
  if (m.len - i < 3U || memcmp(m.ptr + m.len - 3U, "').", 3U) != 0) return;
  femu_slice_t token = femu_slice_from_bytes(m.ptr + i, m.len - 3U - i);
  /* `usize` parses: one to twenty digits that fit. */
  if (!femu_ps_filter_position_fits(line.len, column.len)) return;
  femu_arena_t *a = &c->arena;
  femu_ps_jv_t *metadata = femu_ps_jv_obj(a);
  femu_ps_jv_t *detail = femu_ps_jv_obj(a);
  femu_ps_jv_t *details = femu_ps_jv_arr(a);
  bool ok = femu_ps_jv_put(metadata, "column", femu_ps_jv_str(a, femu_ps_jv_copy(a, column))) &&
            femu_ps_jv_put(metadata, "line", femu_ps_jv_str(a, femu_ps_jv_copy(a, line))) &&
            femu_ps_jv_put(metadata, "token", femu_ps_jv_str(a, femu_ps_jv_copy(a, token))) &&
            femu_ps_jv_put(metadata, "message", femu_ps_jv_cstr(a, "syntax error")) &&
            femu_ps_jv_put(detail, "@type", femu_ps_jv_cstr(a, "type.googleapis.com/google.rpc.ErrorInfo")) &&
            femu_ps_jv_put(detail, "reason", femu_ps_jv_cstr(a, "FILTER_EXPRESSION_FAILED_TO_PARSE")) &&
            femu_ps_jv_put(detail, "domain", femu_ps_jv_cstr(a, "pubsub.googleapis.com")) &&
            femu_ps_jv_put(detail, "metadata", metadata) && femu_ps_jv_push(details, detail);
  if (ok) c->error.details = details;
}

static const char k_route_not_found_head[] =
    "<!DOCTYPE html>\n"
    "<html lang=en>\n"
    "  <meta charset=utf-8>\n"
    "  <meta name=viewport content=\"initial-scale=1, minimum-scale=1, width=device-width\">\n"
    "  <title>Error 404 (Not Found)!!1</title>\n"
    "  <style>\n"
    "    *{margin:0;padding:0}html,code{font:15px/22px arial,sans-serif}html{background:#fff;color:#222;padding:15px}"
    "body{margin:7% auto 0;max-width:390px;min-height:180px;padding:30px 0 15px}* > body{background:url(//www.google."
    "com/images/errors/robot.png) 100% 5px no-repeat;padding-right:205px}p{margin:11px 0 22px;overflow:hidden}ins{"
    "color:#777;text-decoration:none}a img{border:0}@media screen and (max-width:772px){body{background:none;margin-"
    "top:0;max-width:none;padding-right:0}}#logo{background:url(//www.google.com/images/branding/googlelogo/1x/"
    "googlelogo_color_150x54dp.png) no-repeat;margin-left:-5px}@media only screen and (min-resolution:192dpi){#logo{"
    "background:url(//www.google.com/images/branding/googlelogo/2x/googlelogo_color_150x54dp.png) no-repeat 0% 0%/"
    "100% 100%;-moz-border-image:url(//www.google.com/images/branding/googlelogo/2x/googlelogo_color_150x54dp.png) 0}"
    "}@media only screen and (-webkit-min-device-pixel-ratio:2){#logo{background:url(//www.google.com/images/"
    "branding/googlelogo/2x/googlelogo_color_150x54dp.png) no-repeat;-webkit-background-size:100% 100%}}#logo{"
    "display:inline-block;height:54px;width:150px}\n"
    "  </style>\n"
    "  <a href=//www.google.com/><span id=logo aria-label=Google></span></a>\n"
    "  <p><b>404.</b> <ins>That\xE2\x80\x99s an error.</ins>\n"
    "  <p>The requested URL <code>";
static const char k_route_not_found_tail[] =
    "</code> was not found on this server.  <ins>That\xE2\x80\x99s all we know.</ins>\n";

/* Reads a body serde_json refuses with production's JSON grammar, which takes more than serde_json does and names a
 * syntax error in its own words. False when the request failed. */
static bool strict_lenient_body(rest_ctx_t *c, femu_slice_t raw, femu_json_val_t *body) {
  femu_json_esf_error_t diag;
  femu_json_esf_status_t status = femu_json_esf_visit_ex(raw, false, true, &c->arena, body, &diag, NULL, NULL);
  if (status == FEMU_JSON_ESF_OK) return true;
  femu_slice_t message;
  if (status != FEMU_JSON_ESF_ERR_SYNTAX || !femu_json_esf_render(&diag, raw, &c->arena, &message)) return fail_oom(c);
  fail_invalid(c, "");
  femu_ps_buf_slice(&c->error.message, message);
  return false;
}

/* `route_not_found_response`: production's HTML page with the path escaped. */
static void route_not_found_reply(femu_slice_t path, femu_ps_rest_reply_t *reply) {
  reply->status = 404U;
  reply->content_type = "text/html; charset=UTF-8";
  femu_ps_buf_free(&reply->body);
  femu_ps_buf_init(&reply->body);
  femu_ps_buf_str(&reply->body, k_route_not_found_head);
  static const char *const k_escapes[] = {NULL, "&amp;", "&lt;", "&gt;", "&quot;", "&#39;"};
  for (size_t i = 0U; i < path.len; i++) {
    uint8_t escape = femu_ps_html_escape(path.ptr[i]);
    if (escape == 0U) {
      femu_ps_buf_bytes(&reply->body, path.ptr + i, 1U);
    } else {
      femu_ps_buf_str(&reply->body, k_escapes[escape]);
    }
  }
  femu_ps_buf_str(&reply->body, k_route_not_found_tail);
}


void femu_ps_rest_handle(femu_ps_service_t *svc, const femu_ps_rest_request_t *request, femu_ps_reading_t at,
                         femu_ps_rest_reply_t *reply) {
  rest_ctx_t ctx;
  memset(&ctx, 0, sizeof(ctx));
  ctx.svc = svc;
  ctx.strict = svc->strict;
  ctx.at = at;
  femu_ps_buf_init(&ctx.error.message);
  reply->may_wait = false;
  if (!femu_arena_init(&ctx.arena, 4096U)) {
    reply->status = 500U;
    reply->content_type = REST_JSON_TYPE;
    return;
  }
  rest_ctx_t *c = &ctx;
  /* Authentication (authentication.rs) runs before the body is read. */
  femu_slice_t authorization[8];
  size_t authorization_count = 0U;
  bool api_key = false;
  for (size_t i = 0U; i < request->header_count; i++) {
    if (femu_ps_lower_equals(request->headers[i].name.ptr, request->headers[i].name.len, (const uint8_t *)"authorization", 13U)) {
      if (authorization_count < 8U) authorization[authorization_count] = request->headers[i].value;
      authorization_count++;
    } else if (femu_ps_lower_equals(request->headers[i].name.ptr, request->headers[i].name.len, (const uint8_t *)"x-goog-api-key", 14U)) {
      api_key = true;
    }
  }
  /* More than eight values can never be the one exact credential. */
  femu_ps_auth_t auth = femu_ps_authenticate(svc, authorization, femu_ps_auth_count(authorization_count), api_key,
                                             request->query);
  if (auth == FEMU_PS_AUTH_MISSING) {
    fail_status(c, 403U, "PERMISSION_DENIED", FEMU_PS_MISSING_CREDENTIAL_MESSAGE);
    error_reply(c, reply);
    goto done;
  }
  if (auth == FEMU_PS_AUTH_INVALID) {
    FEMU_TRIAGE_NOTE(svc->strict && !api_key && !query_credential(request->query) && authorization_count == 1U &&
                     femu_ps_bearer_matches(authorization[0].ptr, authorization[0].len, (const uint8_t *)"owner", 5U), svc->divergences,
                     pubsub_owner_401, FEMU_NOTE_OWNER,
                     "note: pubsub: strict refused Bearer owner (401). Set pubsub.authentication.localBearerToken = \"owner\" for local IaC/Admin clients, or use --profile emulator.\n");
    fail_status(c, 401U, "UNAUTHENTICATED", FEMU_PS_INVALID_CREDENTIAL_MESSAGE);
    const char *method = recorded_auth_method(request->method, request->path);
    if (method != NULL) {
      femu_arena_t *a = &c->arena;
      char full[64];
      int n = snprintf(full, sizeof(full), "google.pubsub.v1.Publisher.%s", method);
      femu_ps_jv_t *metadata = femu_ps_jv_obj(a);
      femu_ps_jv_t *detail = femu_ps_jv_obj(a);
      femu_ps_jv_t *details = femu_ps_jv_arr(a);
      if (femu_ps_jv_put(metadata, "method", str_of(c, full, (size_t)n)) &&
          femu_ps_jv_put(metadata, "service", femu_ps_jv_cstr(a, "pubsub.googleapis.com")) &&
          femu_ps_jv_put(detail, "@type", femu_ps_jv_cstr(a, "type.googleapis.com/google.rpc.ErrorInfo")) &&
          femu_ps_jv_put(detail, "reason", femu_ps_jv_cstr(a, "CREDENTIALS_MISSING")) &&
          femu_ps_jv_put(detail, "metadata", metadata) && femu_ps_jv_push(details, detail)) {
        c->error.details = details;
      }
    }
    error_reply(c, reply);
    goto done;
  }
  /* The body bound: strict answers production's text; the emulator the reader's. */
  _Static_assert(FEMU_PS_MAX_MESSAGE_BYTES == 10485760U && FEMU_PS_REST_MAX_JSON_BYTES == 11534336U,
                 "the bounds femu_ps_body_fits reads");
  if (!femu_ps_body_fits(c->strict, request->body.len)) {
    fail_invalid(c, c->strict ? "Request payload size exceeds the limit: 10485760 bytes."
                              : "request body is too large: length limit exceeded");
    error_reply(c, reply);
    goto done;
  }
  femu_json_val_t body;
  if (request->body.len == 0U) {
    memset(&body, 0, sizeof(body));
    body.kind = FEMU_JSON_OBJECT;
  } else {
    /* serde_json decides what is JSON (its nesting limit included); the tree is then built by femu_json, which accepts
     * everything serde_json does within that limit. */
    femu_ps_buf_t why;
    femu_ps_buf_init(&why);
    bool valid = femu_ps_serde_json_check(request->body, &why);
    femu_json_parse_opts_t opts = {FEMU_PS_SERDE_MAX_DEPTH + 1U, false};
    femu_json_err_t e = valid ? femu_json_parse_preserve_number_kinds_ex(request->body, &c->arena, opts, &body) : FEMU_JSON_OK;
    if (e == FEMU_JSON_ERR_OOM || why.failed) {
      femu_ps_buf_free(&why);
      fail_oom(c);
      error_reply(c, reply);
      goto done;
    }
    bool accepted = valid && e == FEMU_JSON_OK;
    if (!accepted && c->strict) {
      if (!strict_lenient_body(c, request->body, &body)) {
        femu_ps_buf_free(&why);
        error_reply(c, reply);
        goto done;
      }
      accepted = true;
    }
    if (!accepted) {
      fail_invalid(c, "request body is not JSON: ");
      if (valid) {
        femu_ps_buf_str(&c->error.message, "expected value at line 1 column 1"); /* the two parsers disagree */
      } else {
        femu_ps_buf_bytes(&c->error.message, why.ptr, why.len);
      }
      femu_ps_buf_free(&why);
      error_reply(c, reply);
      goto done;
    }
    femu_ps_buf_free(&why);
  }
  c->schema = FEMU_PS_SCHEMA_MAP;
  if (request->neg_cached_404) {
    char msg[512];
    snprintf(msg, sizeof(msg), "Resource not found (resource=%.*s).",
             (int)request->neg_resource_id.len, (const char *)request->neg_resource_id.ptr);
    fail_status(c, 404U, "NOT_FOUND", msg);
    error_reply(c, reply);
    goto done;
  }
  if (dispatch(c, request->method, request->path, request->query, &body, request->body)) {
    reply->status = 200U;
    reply->content_type = REST_JSON_TYPE;
    reply->may_wait = c->may_wait;
    femu_ps_buf_free(&reply->body);
    femu_ps_buf_init(&reply->body);
    if (!femu_ps_jv_write(c->result, c->strict, c->schema, &reply->body)) {
      femu_ps_buf_free(&reply->body);
      femu_ps_buf_init(&reply->body);
      reply->status = 500U;
    }
    goto done;
  }
  if (femu_ps_route_page(c->strict, c->route_missed)) {
    route_not_found_reply(request->path, reply);
    goto done;
  }
  if (c->strict && c->error.details == NULL && c->error.message.ptr != NULL) filter_error_details(c);
  error_reply(c, reply);
done:
  femu_ps_buf_free(&ctx.error.message);
  femu_arena_destroy(&ctx.arena);
}
