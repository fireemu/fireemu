#ifndef FEMU_FN_REMOTE_CONFIG_H
#define FEMU_FN_REMOTE_CONFIG_H

#include "femu_clock.h"
#include "femu_json.h"
#include "pal.h"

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

/* An object with exactly `expected` members. The parser keeps the last occurrence of each key, so counting the known keys excludes every unknown field. */
static inline bool femu_fn_remote_counted(bool is_object, uint64_t count, uint64_t expected)
  _ensures(return == (is_object && count == expected))
{
  return is_object && count == expected;
}

/* The members an object may have: `base` required ones and one for each optional field that is present. */
static inline uint64_t femu_fn_remote_members(uint64_t base, bool a, bool b, bool c, bool d, bool e)
  _requires(base <= 1000)
  _ensures(return == base + (a ? 1 : 0) + (b ? 1 : 0) + (c ? 1 : 0) + (d ? 1 : 0) + (e ? 1 : 0))
{
  return base + (a ? 1U : 0U) + (b ? 1U : 0U) + (c ? 1U : 0U) + (d ? 1U : 0U) + (e ? 1U : 0U);
}

/* A version number: a JSON integer the parser kept as INT64 (it uses UINT64 only above INT64_MAX and DOUBLE for -0), within 0..2^53-1. */
static inline bool femu_fn_remote_number_ok(bool is_int64, int64_t n)
  _ensures(return == (is_int64 && n >= 0 && n <= 9007199254740991))
{
  if (!is_int64) return false;
  return femu_fn_remote_safe(n);
}

/* An optional field is absent or a string. */
static inline bool femu_fn_remote_optional_ok(bool present, bool is_string)
  _ensures(return == (!present || is_string))
{
  return !present || is_string;
}

/* A required text field is a nonempty string. */
static inline bool femu_fn_remote_text_ok(bool is_string, uint64_t len)
  _ensures(return == (is_string && len > 0))
{
  return is_string && len > 0U;
}

/* `s[0..n)` is `prefix` followed by `project`: "projects/{project}" or the full resource name of the template. */
static inline bool femu_fn_remote_named(_array const uint8_t *s, size_t n, _array const uint8_t *prefix, size_t pn,
                                        _array const uint8_t *project, size_t qn)
  _requires(n <= s._length && pn <= prefix._length && qn <= project._length)
  _ensures(return == ((_specint)n == (_specint)pn + (_specint)qn && _forall(size_t k, k < pn ==> s[k] == prefix[k]) &&
                      _forall(size_t k, k < qn ==> s[pn + k] == project[k])))
{
  if (!femu_fn_remote_length(n, pn, qn)) return false;
  for (size_t i = 0U; i < pn; i++)
    _invariant(i <= pn && pn <= n && n <= s._length && pn <= prefix._length && qn <= project._length && n - pn == qn)
    _invariant(_forall(size_t k, k < i ==> s[k] == prefix[k]))
  {
    if (s[i] != prefix[i]) return false;
  }
  for (size_t j = 0U; j < qn; j++)
    _invariant(j <= qn && pn <= n && n <= s._length && pn <= prefix._length && qn <= project._length && n - pn == qn)
    _invariant(_forall(size_t k, k < pn ==> s[k] == prefix[k]))
    _invariant(_forall(size_t k, k < j ==> s[pn + k] == project[k]))
  {
    if (s[pn + j] != project[j]) return false;
  }
  return true;
}

/* The glue below reads the JSON trees (femu_json_val_t); each choice is one of the kernels above. */
static inline bool femu_fn_remote_object(const femu_json_val_t *obj, size_t count) {
  bool is_object = obj && obj->kind == FEMU_JSON_OBJECT;
  return femu_fn_remote_counted(is_object, is_object ? obj->u.object_val.count : 0U, count);
}

static inline const femu_json_val_t *femu_fn_remote_get(const femu_json_val_t *obj, const char *key) {
  return femu_json_object_get(obj, femu_slice_from_cstr(key));
}

static inline bool femu_fn_remote_number(const femu_json_val_t *v) {
  bool is_int64 = v && v->kind == FEMU_JSON_INT64;
  return femu_fn_remote_number_ok(is_int64, is_int64 ? v->u.int64_val : 0);
}

_Static_assert(FEMU_JSON_STRING == 4, "the string tag used by the nullable JSON projection");

static inline bool femu_fn_remote_optional(_nullable const femu_json_val_t *v)
  _ensures(return == (v == NULL || (_Bool)_inline_pulse(UInt32.v (reveal val_v).fld_kind = 4)))
{
  return femu_fn_remote_optional_ok(v != NULL, v && v->kind == FEMU_JSON_STRING);
}

static inline bool femu_fn_remote_text(const femu_json_val_t *v) {
  bool is_string = v && v->kind == FEMU_JSON_STRING;
  return femu_fn_remote_text_ok(is_string, is_string ? v->u.str_val.len : 0U);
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
  return femu_fn_remote_named(s.ptr, s.len, (const uint8_t *)prefix, strlen(prefix), (const uint8_t *)project, strlen(project));
}

static inline bool femu_fn_remote_user(const femu_json_val_t *user) {
  const femu_json_val_t *name = femu_fn_remote_get(user, "name");
  const femu_json_val_t *image = femu_fn_remote_get(user, "imageUrl");
  return femu_fn_remote_object(user, femu_fn_remote_members(1U, name != NULL, image != NULL, false, false, false)) &&
         femu_fn_remote_text(femu_fn_remote_get(user, "email")) &&
         femu_fn_remote_optional(name) && femu_fn_remote_optional(image);
}

static inline bool femu_fn_remote_data(const femu_json_val_t *data) {
  const femu_json_val_t *user = femu_fn_remote_get(data, "updateUser");
  const femu_json_val_t *desc = femu_fn_remote_get(data, "description");
  const femu_json_val_t *origin = femu_fn_remote_get(data, "updateOrigin");
  const femu_json_val_t *type = femu_fn_remote_get(data, "updateType");
  const femu_json_val_t *rollback = femu_fn_remote_get(data, "rollbackSource");
  size_t count = femu_fn_remote_members(2U, user != NULL, desc != NULL, origin != NULL, type != NULL, rollback != NULL);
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
  return femu_fn_remote_object(ctx, femu_fn_remote_members(5U, subject != NULL, false, false, false, false)) && femu_fn_remote_text(femu_fn_remote_get(ctx, "id")) &&
         femu_fn_remote_time(femu_fn_remote_get(ctx, "time")) &&
         femu_fn_remote_equal(femu_fn_remote_get(ctx, "specversion"), "1.0") &&
         femu_fn_remote_equal(femu_fn_remote_get(ctx, "type"), "google.firebase.remoteconfig.remoteConfig.v1.updated") &&
         femu_fn_remote_project(femu_fn_remote_get(ctx, "source"), "//firebaseremoteconfig.googleapis.com/projects/", project) &&
         (!subject || femu_fn_remote_project(subject, "projects/", project));
}

static inline bool femu_fn_remote_valid(const femu_json_val_t *body, const char *project) {
  const femu_json_val_t *v1 = femu_fn_remote_get(body, "v1Context");
  const femu_json_val_t *v2 = femu_fn_remote_get(body, "v2Context");
  return femu_fn_remote_object(body, femu_fn_remote_members(1U, v1 != NULL, v2 != NULL, false, false, false)) &&
         femu_fn_remote_data(femu_fn_remote_get(body, "data")) &&
         (!v1 || femu_fn_remote_v1(v1, project)) && (!v2 || femu_fn_remote_v2(v2, project));
}
#endif
