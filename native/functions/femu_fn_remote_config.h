#ifndef FEMU_FN_REMOTE_CONFIG_H
#define FEMU_FN_REMOTE_CONFIG_H

#include "femu_clock.h"
#include "femu_json.h"

static inline bool femu_fn_remote_safe(int64_t n)
  _ensures(return == (n >= 0 && n <= 9007199254740991))
{
  return n >= 0 && n <= 9007199254740991LL;
}

static inline bool femu_fn_remote_length(size_t total, size_t prefix, size_t project)
  _ensures(return == ((_specint)total == (_specint)prefix + (_specint)project))
{
  return total >= prefix && total - prefix == project;
}

/* The parser keeps the last occurrence of each key. Counting required and present optional keys therefore excludes every unknown field. */
static inline bool femu_fn_remote_object(const femu_json_val_t *obj, size_t count) {
  return obj && obj->kind == FEMU_JSON_OBJECT && obj->u.object_val.count == count;
}

static inline const femu_json_val_t *femu_fn_remote_get(const femu_json_val_t *obj, const char *key) {
  return femu_json_object_get(obj, femu_slice_from_cstr(key));
}

static inline bool femu_fn_remote_number(const femu_json_val_t *v) {
  /* The number-preserving parser uses UINT64 only above INT64_MAX and DOUBLE for -0. */
  return v && v->kind == FEMU_JSON_INT64 && femu_fn_remote_safe(v->u.int64_val);
}

static inline bool femu_fn_remote_optional(const femu_json_val_t *v) {
  return !v || v->kind == FEMU_JSON_STRING;
}

static inline bool femu_fn_remote_text(const femu_json_val_t *v) {
  return v && v->kind == FEMU_JSON_STRING && v->u.str_val.len != 0;
}

static inline bool femu_fn_remote_time(const femu_json_val_t *v) {
  femu_i128_t instant;
  return v && v->kind == FEMU_JSON_STRING && femu_parse_rfc3339(v->u.str_val, &instant, NULL) == FEMU_CLOCK_OK;
}

static inline bool femu_fn_remote_equal(const femu_json_val_t *v, const char *text) {
  return v && v->kind == FEMU_JSON_STRING && femu_slice_eq(v->u.str_val, femu_slice_from_cstr(text));
}

static inline bool femu_fn_remote_project(const femu_json_val_t *v, const char *prefix, const char *project) {
  if (!v || v->kind != FEMU_JSON_STRING) return false;
  const femu_slice_t s = v->u.str_val;
  const size_t head = strlen(prefix), tail = strlen(project);
  return femu_fn_remote_length(s.len, head, tail) && !memcmp(s.ptr, prefix, head) && !memcmp(s.ptr + head, project, tail);
}

static inline bool femu_fn_remote_user(const femu_json_val_t *user) {
  const femu_json_val_t *name = femu_fn_remote_get(user, "name");
  const femu_json_val_t *image = femu_fn_remote_get(user, "imageUrl");
  return femu_fn_remote_object(user, 1U + (name != NULL) + (image != NULL)) &&
         femu_fn_remote_text(femu_fn_remote_get(user, "email")) &&
         femu_fn_remote_optional(name) && femu_fn_remote_optional(image);
}

static inline bool femu_fn_remote_data(const femu_json_val_t *data) {
  const femu_json_val_t *user = femu_fn_remote_get(data, "updateUser");
  const femu_json_val_t *desc = femu_fn_remote_get(data, "description");
  const femu_json_val_t *origin = femu_fn_remote_get(data, "updateOrigin");
  const femu_json_val_t *type = femu_fn_remote_get(data, "updateType");
  const femu_json_val_t *rollback = femu_fn_remote_get(data, "rollbackSource");
  size_t count = 2U + (user != NULL) + (desc != NULL) + (origin != NULL) + (type != NULL) + (rollback != NULL);
  return femu_fn_remote_object(data, count) &&
         femu_fn_remote_number(femu_fn_remote_get(data, "versionNumber")) &&
         femu_fn_remote_time(femu_fn_remote_get(data, "updateTime")) &&
         femu_fn_remote_optional(desc) && femu_fn_remote_optional(origin) && femu_fn_remote_optional(type) &&
         (!user || femu_fn_remote_user(user)) && (!rollback || femu_fn_remote_number(rollback));
}

static inline bool femu_fn_remote_v1(const femu_json_val_t *ctx, const char *project) {
  const femu_json_val_t *resource = femu_fn_remote_get(ctx, "resource");
  return femu_fn_remote_object(ctx, 4) && femu_fn_remote_text(femu_fn_remote_get(ctx, "eventId")) &&
         femu_fn_remote_time(femu_fn_remote_get(ctx, "timestamp")) &&
         femu_fn_remote_equal(femu_fn_remote_get(ctx, "eventType"), "google.firebase.remoteconfig.update") &&
         femu_fn_remote_object(resource, 2) &&
         femu_fn_remote_equal(femu_fn_remote_get(resource, "service"), "firebaseremoteconfig.googleapis.com") &&
         femu_fn_remote_project(femu_fn_remote_get(resource, "name"), "projects/", project);
}

static inline bool femu_fn_remote_v2(const femu_json_val_t *ctx, const char *project) {
  const femu_json_val_t *subject = femu_fn_remote_get(ctx, "subject");
  return femu_fn_remote_object(ctx, 5U + (subject != NULL)) && femu_fn_remote_text(femu_fn_remote_get(ctx, "id")) &&
         femu_fn_remote_time(femu_fn_remote_get(ctx, "time")) &&
         femu_fn_remote_equal(femu_fn_remote_get(ctx, "specversion"), "1.0") &&
         femu_fn_remote_equal(femu_fn_remote_get(ctx, "type"), "google.firebase.remoteconfig.remoteConfig.v1.updated") &&
         femu_fn_remote_project(femu_fn_remote_get(ctx, "source"), "//firebaseremoteconfig.googleapis.com/projects/", project) &&
         (!subject || femu_fn_remote_project(subject, "projects/", project));
}

static inline bool femu_fn_remote_valid(const femu_json_val_t *body, const char *project) {
  const femu_json_val_t *v1 = femu_fn_remote_get(body, "v1Context");
  const femu_json_val_t *v2 = femu_fn_remote_get(body, "v2Context");
  return femu_fn_remote_object(body, 1U + (v1 != NULL) + (v2 != NULL)) &&
         femu_fn_remote_data(femu_fn_remote_get(body, "data")) &&
         (!v1 || femu_fn_remote_v1(v1, project)) && (!v2 || femu_fn_remote_v2(v2, project));
}
#endif
