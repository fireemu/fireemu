#ifndef FEMU_STORAGE_TARGETS_H
#define FEMU_STORAGE_TARGETS_H

#include "femu_cel.h"
#include "femu_slice.h"
#include "femu_storage_pal.h"

/* Limits for firebase.json rules targets and their resolved .firebaserc buckets (config.rs). */
#define FEMU_STORAGE_RULE_TARGETS 64U
#define FEMU_STORAGE_RULE_BUCKETS 1024U
#define FEMU_STORAGE_BUCKET_BYTES 222U

/* BucketName::try_new is also used at startup, before applying any stricter production naming checks. */
static inline const char *femu_storage_bucket_violation(femu_slice_t bucket) {
  if (bucket.len == 0U) return "name is empty";
  if (bucket.len > FEMU_STORAGE_BUCKET_BYTES) return "name is too long";
  for (size_t i = 0U; i < bucket.len; i++) {
    if (!femu_storage_bucket_char(bucket.ptr[i])) return "bucket name contains an invalid character";
  }
  return NULL;
}

typedef struct {
  uint8_t name[FEMU_STORAGE_BUCKET_BYTES];
  size_t len;
  size_t target;
} femu_storage_binding_t;

/* The CLI owns one compiled ruleset per target. The server borrows the sorted bindings until a global replacement. */
typedef struct {
  uint32_t count;
  femu_storage_binding_t bindings[FEMU_STORAGE_RULE_BUCKETS];
  femu_cel_ruleset_t *rules[FEMU_STORAGE_RULE_TARGETS];
} femu_storage_targets_t;

static inline femu_slice_t femu_storage_binding_name(const femu_storage_binding_t *binding) {
  return femu_slice_from_bytes(binding->name, binding->len);
}

static inline const femu_cel_ruleset_t *femu_storage_lookup_rules(const femu_storage_binding_t *bindings, uint32_t count,
                                                                  femu_cel_ruleset_t *const *rules, femu_slice_t bucket) {
  uint32_t lo = 0U, hi = count;
  while (lo < hi) {
    uint32_t mid = femu_storage_target_midpoint(lo, hi);
    const femu_storage_binding_t *binding = &bindings[mid];
    int cmp = femu_slice_cmp(bucket, femu_storage_binding_name(binding));
    if (cmp == 0) return rules[binding->target];
    if (cmp < 0) hi = mid;
    else lo = mid + 1U;
  }
  return NULL;
}

static inline const femu_cel_ruleset_t *femu_storage_target_rules(const femu_storage_targets_t *targets,
                                                                  femu_slice_t bucket) {
  if (targets == NULL) return NULL;
  return femu_storage_lookup_rules(targets->bindings, targets->count, targets->rules, bucket);
}

#endif
