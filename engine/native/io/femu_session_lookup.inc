/* The registry layout and project lookups are independent of the HTTP control routes. */
#include "femu_session_registry.h"

#include <string.h>

typedef struct {
  char name[FEMU_SESSION_ID_MAX + 1U];
  char project[FEMU_SESSION_ID_MAX + 1U];
  struct femu_fault_plan *fault_plan;
  char **buckets; /* a sorted set, as the reference's `BTreeSet` */
  size_t bucket_count;
  char **api_keys;
  size_t api_key_count;
  /* The lifecycle serial of a named session (0 for the default one): drawn from the registry's counter when the
   * session is registered and at each reset and restore (`femu_session_scope.h`). */
  uint64_t serial;
  uint64_t restored_serial; /* Strict ID token epoch only. Zero selects the live serial. */
  femu_session_snapshots_t snapshots;
  /* The Auth store of a named session (empty for the default one, whose store is the daemon's): a request for the
   * project and a verification of its tokens work on a fork view of it (`femu_auth_project.c`). */
  femu_cow_btree_t auth;
} session_t;

struct femu_session_registry {
  char default_project[FEMU_SESSION_ID_MAX + 1U];
  bool require_demo_prefix;
  session_t rows[FEMU_SESSIONS_MAX]; /* sorted by name, as the reference's `BTreeMap` */
  size_t count;
  uint64_t last_serial; /* daemon-wide (reference `next_lifecycle_serial`): a value is never drawn twice */
};

static bool slice_is(femu_slice_t s, const char *text) {
  size_t n = strlen(text);
  return s.len == n && (n == 0U || memcmp(s.ptr, text, n) == 0);
}

size_t femu_sessions_count(const femu_session_registry_t *reg) {
  return reg->count;
}

static const session_t *find_project(const femu_session_registry_t *reg, femu_slice_t project) {
  for (size_t i = 0U; i < reg->count; i++) {
    if (slice_is(project, reg->rows[i].project)) return &reg->rows[i];
  }
  return NULL;
}

bool femu_sessions_named_serial(const femu_session_registry_t *reg, femu_slice_t project, uint64_t *out_serial, uint64_t *restored) {
  if (femu_slice_eq(project, femu_slice_from_cstr(reg->default_project))) return false;
  const session_t *s = find_project(reg, project);
  if (s == NULL) return false;
  *out_serial = s->serial;
  if (restored) *restored = s->restored_serial;
  return true;
}

/* `conventional_bucket_project`: the project a default bucket's name carries (empty: not such a name). */
static femu_slice_t conventional_bucket_project(femu_slice_t bucket) {
  static const char appspot[] = ".appspot.com";
  static const char storage[] = ".firebasestorage.app";
  static const struct {
    const char *text;
    size_t length;
  } suffixes[] = {{appspot, sizeof(appspot) - 1U}, {storage, sizeof(storage) - 1U}};
  for (size_t i = 0U; i < sizeof(suffixes) / sizeof(suffixes[0]); i++) {
    size_t n = suffixes[i].length;
    if (bucket.len > n && memcmp(bucket.ptr + bucket.len - n, suffixes[i].text, n) == 0) {
      return femu_slice_from_bytes(bucket.ptr, bucket.len - n);
    }
  }
  return femu_slice_from_bytes(NULL, 0U);
}

const char *femu_sessions_project_of_bucket(const femu_session_registry_t *reg, femu_slice_t bucket) {
  femu_slice_t conventional = conventional_bucket_project(bucket);
  if (conventional.len > 0U) {
    const session_t *owner = find_project(reg, conventional);
    if (owner != NULL) return owner->project;
  }
  for (size_t i = 0U; i < reg->count; i++) {
    for (size_t k = 0U; k < reg->rows[i].bucket_count; k++) {
      const char *held = reg->rows[i].buckets[k];
      if (femu_bytes_eq(bucket.ptr, bucket.len, (const uint8_t *)held, strlen(held))) return reg->rows[i].project;
    }
  }
  return reg->default_project;
}
