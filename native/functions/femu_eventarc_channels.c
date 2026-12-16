#include "femu_eventarc_channels.h"
#include "femu_crypto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(__APPLE__)
#include <stdlib.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

#define CHANNEL_TYPE "type.googleapis.com/google.cloud.eventarc.v1.Channel"
#define METADATA_TYPE "type.googleapis.com/google.cloud.eventarc.v1.OperationMetadata"
#define EVENTARC_SERVICE_NAME "eventarc.googleapis.com"

#define UPDATE_AFTER_READY (20ULL * FEMU_EA_NANOS_PER_MILLI)
#define CHANNEL_BEFORE_OPERATION (6ULL * FEMU_EA_NANOS_PER_MILLI)
#define UPDATE_AFTER_DELETE (2ULL * FEMU_EA_NANOS_PER_MILLI)

typedef enum {
  EA_PHASE_CREATING = 0,
  EA_PHASE_ACTIVE,
  EA_PHASE_DELETING
} ea_phase_t;

typedef enum {
  EA_VERB_CREATE = 0,
  EA_VERB_DELETE
} ea_verb_t;

typedef struct {
  char name[512];
  char uid[64];
  uint16_t suffix;
  uint64_t create_time;
  uint64_t ready_at;
  uint64_t update_time;
  bool deleting;
  uint64_t delete_start;
  uint64_t delete_end;
} ea_ch_record_t;

typedef struct {
  char uid[64];
  uint64_t create_time;
} ea_retired_t;

typedef struct {
  char name[512];
  ea_verb_t verb;
  char target[512];
  uint64_t create_time;
  uint64_t end_time;
  bool has_create_resp;
  femu_ea_channel_view_t create_resp;
} ea_op_t;

struct femu_ea_channel_store {
  femu_ea_timing_t timing;
  uint64_t now;
  bool has_next_deletion;
  uint64_t next_deletion;
  ea_ch_record_t *channels;
  size_t channel_count;
  size_t channel_cap;
  ea_retired_t *retired;
  size_t retired_count;
  size_t retired_cap;
  ea_op_t *ops;
  size_t op_count;
  size_t op_cap;
};

/* Ids and operation names come from the operating system's CSPRNG (femu_crypto_random_bytes), as every other
 * random value of the server does. When it fails, the change that needed them is refused and nothing is kept. */
static bool rand_u64(uint64_t *out) {
  return femu_crypto_random_bytes((uint8_t *)out, sizeof(*out));
}

static bool gen_uuid(char out[64]) {
  uint64_t hi, lo;
  if (!rand_u64(&hi) || !rand_u64(&lo)) return false;
  hi = (hi & 0xffffffffffff0fffULL) | 0x0000000000004000ULL;
  lo = (lo & 0x3fffffffffffffffULL) | 0x8000000000000000ULL;
  snprintf(out, 64U, "%08x-%04x-%04x-%04x-%012llx",
           (unsigned)(hi >> 32), (unsigned)((hi >> 16) & 0xffffU), (unsigned)(hi & 0xffffU),
           (unsigned)(lo >> 48), (unsigned long long)(lo & 0xffffffffffffULL));
  return true;
}

static bool gen_hex8(char out[9]) {
  uint64_t v;
  if (!rand_u64(&v)) return false;
  snprintf(out, 9U, "%08x", (uint32_t)v);
  return true;
}

static bool gen_topic_suffix(uint16_t *out) {
  uint64_t v;
  if (!rand_u64(&v)) return false;
  *out = (uint16_t)(v % 1000ULL);
  return true;
}

void femu_ea_rfc3339(uint64_t nanos, char out[40]) {
  time_t secs = (time_t)(nanos / FEMU_EA_NANOS_PER_SECOND);
  uint64_t frac = nanos % FEMU_EA_NANOS_PER_SECOND;
  struct tm tm_utc;
  memset(&tm_utc, 0, sizeof(tm_utc));
  /* Unsigned 64-bit nanoseconds span 1970 through 2554, always a four-digit year. */
  if (!gmtime_r(&secs, &tm_utc) || strftime(out, 40U, "%Y-%m-%dT%H:%M:%S", &tm_utc) != 19U) {
    out[0] = '\0';
    return;
  }
  snprintf(out + 19U, 21U, ".%09lluZ", (unsigned long long)frac);
}

static void put_indent(femu_ea_buf_t *b, int indent) {
  for (int i = 0; i < indent; i++) femu_ea_buf_putc(b, ' ');
}

void femu_ea_channel_view_write_pretty(femu_ea_buf_t *b, const femu_ea_channel_view_t *v, bool typed, int indent) {
  char ctime[40], utime[40];
  femu_ea_rfc3339(v->create_time, ctime);
  femu_ea_rfc3339(v->update_time, utime);
  int inner = indent + 2;
  femu_ea_buf_puts(b, "{\n");
  if (typed) {
    put_indent(b, inner);
    femu_ea_buf_puts(b, "\"@type\": ");
    femu_ea_buf_put_json_str(b, CHANNEL_TYPE, strlen(CHANNEL_TYPE));
    femu_ea_buf_puts(b, ",\n");
  }
  put_indent(b, inner);
  femu_ea_buf_puts(b, "\"name\": ");
  femu_ea_buf_put_json_str(b, v->name, strlen(v->name));
  femu_ea_buf_puts(b, ",\n");
  put_indent(b, inner);
  femu_ea_buf_puts(b, "\"uid\": ");
  femu_ea_buf_put_json_str(b, v->uid, strlen(v->uid));
  femu_ea_buf_puts(b, ",\n");
  put_indent(b, inner);
  femu_ea_buf_puts(b, "\"createTime\": ");
  femu_ea_buf_put_json_str(b, ctime, strlen(ctime));
  femu_ea_buf_puts(b, ",\n");
  put_indent(b, inner);
  femu_ea_buf_puts(b, "\"updateTime\": ");
  femu_ea_buf_put_json_str(b, utime, strlen(utime));
  femu_ea_buf_puts(b, ",\n");
  put_indent(b, inner);
  femu_ea_buf_puts(b, "\"pubsubTopic\": ");
  femu_ea_buf_put_json_str(b, v->pubsub_topic, strlen(v->pubsub_topic));
  if (v->active) {
    femu_ea_buf_puts(b, ",\n");
    put_indent(b, inner);
    femu_ea_buf_puts(b, "\"state\": \"ACTIVE\"");
  }
  femu_ea_buf_putc(b, '\n');
  put_indent(b, indent);
  femu_ea_buf_putc(b, '}');
}

static void format_topic(const char *name, uint16_t suffix, char out[512]) {
  out[0] = '\0';
  if (strncmp(name, "projects/", 9U) != 0) return;
  const char *p = name + 9U;
  const char *slash1 = strchr(p, '/');
  if (!slash1) return;
  const char *loc_marker = strstr(slash1, "/locations/");
  if (!loc_marker) return;
  const char *loc = loc_marker + 11U;
  const char *ch_marker = strstr(loc, "/channels/");
  if (!ch_marker) return;
  const char *id = ch_marker + 10U;
  snprintf(out, 512U, "projects/%.*s/topics/eventarc-channel-%.*s-%s-%03u",
           (int)(slash1 - p), p, (int)(ch_marker - loc), loc, id, (unsigned)suffix);
}

static void parent_of(const char *name, char out[512]) {
  const char *m = strstr(name, "/channels/");
  if (!m) {
    snprintf(out, 512U, "%s", name);
    return;
  }
  size_t n = (size_t)(m - name);
  if (n >= 512U) n = 511U;
  memcpy(out, name, n);
  out[n] = '\0';
}

femu_ea_channel_store_t *femu_ea_channel_store_create(void) {
  femu_ea_channel_store_t *s = calloc(1U, sizeof(*s));
  if (!s) return NULL;
  s->timing.create_ns = FEMU_EA_DEFAULT_CREATE_NS;
  s->timing.delete_ns = FEMU_EA_DEFAULT_DELETE_NS;
  return s;
}

void femu_ea_channel_store_destroy(femu_ea_channel_store_t *store) {
  if (!store) return;
  free(store->channels);
  free(store->retired);
  free(store->ops);
  free(store);
}

void femu_ea_channel_store_set_timing(femu_ea_channel_store_t *store, femu_ea_timing_t timing) {
  if (!store) return;
  store->timing = timing;
}

static uint64_t sat_add(uint64_t a, uint64_t b) {
  return b > UINT64_MAX - a ? UINT64_MAX : a + b;
}

static uint64_t sat_sub(uint64_t a, uint64_t b) {
  return a > b ? a - b : 0ULL;
}

static uint64_t settle(femu_ea_channel_store_t *s, uint64_t now) {
  if (now < s->now) now = s->now;
  s->now = now;
  if (!s->has_next_deletion || now < s->next_deletion) return now;
  bool has_next = false;
  uint64_t next_end = 0ULL;
  size_t w = 0U;
  for (size_t i = 0U; i < s->channel_count; i++) {
    ea_ch_record_t *r = &s->channels[i];
    if (r->deleting && now >= r->delete_end) {
      if (s->retired_count == s->retired_cap) {
        size_t ncap = s->retired_cap ? s->retired_cap * 2U : 16U;
        ea_retired_t *nr = realloc(s->retired, ncap * sizeof(*nr));
        if (nr) {
          s->retired = nr;
          s->retired_cap = ncap;
        }
      }
      if (s->retired_count < s->retired_cap) {
        snprintf(s->retired[s->retired_count].uid, sizeof(s->retired[s->retired_count].uid), "%s", r->uid);
        s->retired[s->retired_count].create_time = r->create_time;
        s->retired_count++;
      }
      continue;
    }
    if (r->deleting) {
      if (!has_next || r->delete_end < next_end) {
        has_next = true;
        next_end = r->delete_end;
      }
    }
    if (w != i) s->channels[w] = *r;
    w++;
  }
  s->channel_count = w;
  s->has_next_deletion = has_next;
  s->next_deletion = next_end;
  return now;
}

static ea_phase_t record_phase(const ea_ch_record_t *r, uint64_t now) {
  if (now < r->ready_at) return EA_PHASE_CREATING;
  if (r->deleting) return EA_PHASE_DELETING;
  return EA_PHASE_ACTIVE;
}

static femu_ea_channel_view_t make_view(const ea_ch_record_t *r, ea_phase_t phase) {
  femu_ea_channel_view_t v;
  memset(&v, 0, sizeof(v));
  snprintf(v.name, sizeof(v.name), "%s", r->name);
  snprintf(v.uid, sizeof(v.uid), "%s", r->uid);
  v.create_time = r->create_time;
  if (phase == EA_PHASE_CREATING) {
    v.update_time = r->create_time;
    v.pubsub_topic[0] = '\0';
    v.active = false;
  } else if (phase == EA_PHASE_DELETING) {
    v.update_time = sat_add(r->delete_start, UPDATE_AFTER_DELETE);
    format_topic(r->name, r->suffix, v.pubsub_topic);
    v.active = true;
  } else {
    v.update_time = r->update_time;
    format_topic(r->name, r->suffix, v.pubsub_topic);
    v.active = true;
  }
  return v;
}

static ea_ch_record_t *find_channel(femu_ea_channel_store_t *s, const char *name) {
  for (size_t i = 0U; i < s->channel_count; i++) {
    if (strcmp(s->channels[i].name, name) == 0) return &s->channels[i];
  }
  return NULL;
}

femu_ea_lookup_t femu_ea_channels_lookup(femu_ea_channel_store_t *store, const char *name, uint64_t now) {
  femu_ea_lookup_t res;
  memset(&res, 0, sizeof(res));
  now = settle(store, now);
  ea_ch_record_t *r = find_channel(store, name);
  if (!r) {
    res.kind = FEMU_EA_LOOKUP_ABSENT;
    return res;
  }
  ea_phase_t ph = record_phase(r, now);
  res.view = make_view(r, ph);
  res.kind = (ph == EA_PHASE_CREATING) ? FEMU_EA_LOOKUP_CREATING
           : (ph == EA_PHASE_DELETING) ? FEMU_EA_LOOKUP_DELETING
                                       : FEMU_EA_LOOKUP_READY;
  return res;
}

bool femu_ea_channels_declare(femu_ea_channel_store_t *store, const char *name, uint64_t now) {
  now = settle(store, now);
  if (find_channel(store, name) != NULL) return true;
  if (store->channel_count == store->channel_cap) {
    size_t ncap = store->channel_cap ? store->channel_cap * 2U : 16U;
    ea_ch_record_t *nc = realloc(store->channels, ncap * sizeof(*nc));
    if (!nc) return false;
    store->channels = nc;
    store->channel_cap = ncap;
  }
  ea_ch_record_t *r = &store->channels[store->channel_count];
  memset(r, 0, sizeof(*r));
  if (!gen_uuid(r->uid) || !gen_topic_suffix(&r->suffix)) return false;
  store->channel_count++;
  snprintf(r->name, sizeof(r->name), "%s", name);
  r->create_time = now;
  r->ready_at = now;
  r->update_time = now;
  return true;
}

static bool make_op_name(const char *parent, uint64_t now, char *out, size_t cap) {
  char h1[9], h2[9];
  if (!gen_hex8(h1) || !gen_hex8(h2)) return false;
  snprintf(out, cap, "%s/operations/operation-%llu-%013llx-%s-%s",
           parent, (unsigned long long)(now / FEMU_EA_NANOS_PER_MILLI),
           (unsigned long long)(now / 1000ULL), h1, h2);
  return true;
}

static ea_op_t *alloc_op(femu_ea_channel_store_t *s) {
  if (s->op_count == s->op_cap) {
    size_t ncap = s->op_cap ? s->op_cap * 2U : 16U;
    ea_op_t *no = realloc(s->ops, ncap * sizeof(*no));
    if (!no) return NULL;
    s->ops = no;
    s->op_cap = ncap;
  }
  ea_op_t *op = &s->ops[s->op_count++];
  memset(op, 0, sizeof(*op));
  return op;
}

femu_ea_change_t femu_ea_channels_create(femu_ea_channel_store_t *store, const char *name, uint64_t now,
                                         char *op_name, size_t op_cap) {
  now = settle(store, now);
  if (find_channel(store, name) != NULL) return FEMU_EA_CHANGE_CONFLICT;
  if (store->channel_count == store->channel_cap) {
    size_t ncap = store->channel_cap ? store->channel_cap * 2U : 16U;
    ea_ch_record_t *nc = realloc(store->channels, ncap * sizeof(*nc));
    if (!nc) return FEMU_EA_CHANGE_FAILED;
    store->channels = nc;
    store->channel_cap = ncap;
  }
  ea_op_t *op = alloc_op(store);
  if (!op) return FEMU_EA_CHANGE_FAILED;

  char parent[512];
  parent_of(name, parent);
  uint64_t end = sat_add(now, store->timing.create_ns);

  ea_ch_record_t *r = &store->channels[store->channel_count];
  memset(r, 0, sizeof(*r));
  if (!make_op_name(parent, now, op->name, sizeof(op->name)) || !gen_uuid(r->uid) || !gen_topic_suffix(&r->suffix)) {
    store->op_count--;
    return FEMU_EA_CHANGE_FAILED;
  }
  store->channel_count++;
  snprintf(r->name, sizeof(r->name), "%s", name);
  r->create_time = sat_sub(now, CHANNEL_BEFORE_OPERATION);
  r->ready_at = end;
  r->update_time = sat_add(end, UPDATE_AFTER_READY);

  op->verb = EA_VERB_CREATE;
  snprintf(op->target, sizeof(op->target), "%s", name);
  op->create_time = now;
  op->end_time = end;
  op->has_create_resp = true;
  op->create_resp = make_view(r, EA_PHASE_ACTIVE);
  op->create_resp.update_time = op->create_resp.create_time;

  snprintf(op_name, op_cap, "%s", op->name);
  return FEMU_EA_CHANGE_DONE;
}

femu_ea_change_t femu_ea_channels_delete(femu_ea_channel_store_t *store, const char *name, uint64_t now,
                                         char *op_name, size_t op_cap) {
  now = settle(store, now);
  ea_ch_record_t *r = find_channel(store, name);
  if (!r || r->deleting) return FEMU_EA_CHANGE_CONFLICT;
  ea_op_t *op = alloc_op(store);
  if (!op) return FEMU_EA_CHANGE_FAILED;

  char parent[512];
  parent_of(name, parent);
  if (!make_op_name(parent, now, op->name, sizeof(op->name))) {
    store->op_count--;
    return FEMU_EA_CHANGE_FAILED;
  }

  uint64_t base = now > r->ready_at ? now : r->ready_at;
  uint64_t end = sat_add(base, store->timing.delete_ns);
  uint64_t moved = sat_add(now, UPDATE_AFTER_DELETE);
  r->deleting = true;
  r->delete_start = now;
  r->delete_end = end;
  if (!store->has_next_deletion || end < store->next_deletion) {
    store->has_next_deletion = true;
    store->next_deletion = end;
  }
  if (now < r->ready_at) {
    for (size_t i = 0U; i < store->op_count; i++) {
      ea_op_t *prev = &store->ops[i];
      if (prev->verb == EA_VERB_CREATE && strcmp(prev->target, name) == 0 && prev->has_create_resp &&
          strcmp(prev->create_resp.uid, r->uid) == 0) {
        prev->create_resp.update_time = moved;
      }
    }
  }

  op->verb = EA_VERB_DELETE;
  snprintf(op->target, sizeof(op->target), "%s", name);
  op->create_time = now;
  op->end_time = end;
  op->has_create_resp = false;

  snprintf(op_name, op_cap, "%s", op->name);
  return FEMU_EA_CHANGE_DONE;
}

bool femu_ea_channels_operation_pretty(femu_ea_channel_store_t *store, const char *op_name, uint64_t now,
                                       femu_ea_buf_t *b) {
  now = settle(store, now);
  const ea_op_t *op = NULL;
  for (size_t i = 0U; i < store->op_count; i++) {
    if (strcmp(store->ops[i].name, op_name) == 0) {
      op = &store->ops[i];
      break;
    }
  }
  if (!op) return false;
  bool done = now >= op->end_time;
  char ctime[40], etime[40];
  femu_ea_rfc3339(op->create_time, ctime);
  femu_ea_rfc3339(op->end_time, etime);

  femu_ea_buf_puts(b, "{\n");
  femu_ea_buf_puts(b, "  \"name\": ");
  femu_ea_buf_put_json_str(b, op->name, strlen(op->name));
  femu_ea_buf_puts(b, ",\n  \"metadata\": {\n");
  femu_ea_buf_puts(b, "    \"@type\": ");
  femu_ea_buf_put_json_str(b, METADATA_TYPE, strlen(METADATA_TYPE));
  femu_ea_buf_puts(b, ",\n    \"createTime\": ");
  femu_ea_buf_put_json_str(b, ctime, strlen(ctime));
  if (done) {
    femu_ea_buf_puts(b, ",\n    \"endTime\": ");
    femu_ea_buf_put_json_str(b, etime, strlen(etime));
  }
  femu_ea_buf_puts(b, ",\n    \"target\": ");
  femu_ea_buf_put_json_str(b, op->target, strlen(op->target));
  femu_ea_buf_puts(b, ",\n    \"verb\": ");
  femu_ea_buf_put_json_str(b, op->verb == EA_VERB_CREATE ? "create" : "delete", 6U);
  femu_ea_buf_puts(b, ",\n    \"requestedCancellation\": false,\n");
  femu_ea_buf_puts(b, "    \"apiVersion\": \"v1\"\n  },\n");
  if (done) {
    femu_ea_buf_puts(b, "  \"done\": true,\n  \"response\": ");
    if (op->verb == EA_VERB_CREATE && op->has_create_resp) {
      femu_ea_channel_view_write_pretty(b, &op->create_resp, true, 2);
    } else {
      femu_ea_buf_puts(b, "{\n    \"@type\": ");
      femu_ea_buf_put_json_str(b, CHANNEL_TYPE, strlen(CHANNEL_TYPE));
      femu_ea_buf_puts(b, ",\n    \"name\": ");
      femu_ea_buf_put_json_str(b, op->target, strlen(op->target));
      femu_ea_buf_puts(b, ",\n    \"state\": \"INACTIVE\",\n    \"pubsubTopic\": \"\"\n  }");
    }
    femu_ea_buf_puts(b, "\n}");
  } else {
    femu_ea_buf_puts(b, "  \"done\": false\n}");
  }
  return !b->oom;
}

static int cmp_record_ptr(const void *a, const void *b) {
  const ea_ch_record_t *ra = *(const ea_ch_record_t *const *)a;
  const ea_ch_record_t *rb = *(const ea_ch_record_t *const *)b;
  if (ra->create_time < rb->create_time) return -1;
  if (ra->create_time > rb->create_time) return 1;
  return strcmp(ra->uid, rb->uid);
}

static bool in_scope(const char *name, const char *project, const char *location) {
  char prefix[256];
  int n = snprintf(prefix, sizeof(prefix), "projects/%s/locations/", project);
  if (n < 0 || (size_t)n >= sizeof(prefix)) return false;
  if (strncmp(name, prefix, (size_t)n) != 0) return false;
  if (strcmp(location, "-") == 0) return true;
  const char *rest = name + n;
  size_t llen = strlen(location);
  return strncmp(rest, location, llen) == 0 && rest[llen] == '/';
}

void femu_ea_listing_free(femu_ea_listing_t *listing) {
  if (!listing) return;
  free(listing->items);
  memset(listing, 0, sizeof(*listing));
}

femu_ea_listing_t femu_ea_channels_list(femu_ea_channel_store_t *store, const char *project, const char *location,
                                        const femu_ea_position_t *after, size_t limit, uint64_t now) {
  femu_ea_listing_t res;
  memset(&res, 0, sizeof(res));
  now = settle(store, now);

  bool has_after = false;
  uint64_t after_time = 0ULL;
  const char *after_uid = NULL;
  if (after) {
    bool found = false;
    for (size_t i = 0U; i < store->channel_count; i++) {
      if (strcmp(store->channels[i].uid, after->uid) == 0) {
        after_time = store->channels[i].create_time;
        found = true;
        break;
      }
    }
    if (!found) {
      for (size_t i = 0U; i < store->retired_count; i++) {
        if (strcmp(store->retired[i].uid, after->uid) == 0) {
          after_time = store->retired[i].create_time;
          found = true;
          break;
        }
      }
    }
    if (!found) {
      res.unknown_position = true;
      return res;
    }
    has_after = true;
    after_uid = after->uid;
  }

  if (store->channel_count == 0U) return res;
  const ea_ch_record_t **matched = malloc(store->channel_count * sizeof(*matched));
  if (!matched) {
    res.oom = true;
    return res;
  }
  size_t mcount = 0U;
  for (size_t i = 0U; i < store->channel_count; i++) {
    const ea_ch_record_t *r = &store->channels[i];
    if (!in_scope(r->name, project, location)) continue;
    if (has_after) {
      if (r->create_time < after_time) continue;
      if (r->create_time == after_time && strcmp(r->uid, after_uid) <= 0) continue;
    }
    matched[mcount++] = r;
  }
  qsort(matched, mcount, sizeof(*matched), cmp_record_ptr);
  res.more = mcount > limit;
  size_t take = mcount < limit ? mcount : limit;
  if (take > 0U) {
    res.items = malloc(take * sizeof(*res.items));
    if (!res.items) {
      free(matched);
      res.oom = true;
      return res;
    }
    for (size_t i = 0U; i < take; i++) {
      res.items[i] = make_view(matched[i], record_phase(matched[i], now));
    }
    res.count = take;
  }
  free(matched);
  return res;
}

/* --- Page tokens & FNV-1a project number --- */

static uint64_t fnv1a(const uint8_t *data, size_t n) {
  uint64_t h = 0xcbf29ce484222325ULL;
  for (size_t i = 0U; i < n; i++) {
    h ^= (uint64_t)data[i];
    h *= 0x0100000001b3ULL;
  }
  return h;
}

uint64_t femu_ea_project_number(const char *project) {
  uint64_t h = fnv1a((const uint8_t *)project, strlen(project));
  return 100000000000ULL + (h % 900000000000ULL);
}

static void token_checksum(const uint8_t *msg, size_t n, uint8_t out[8]) {
  uint64_t v = fnv1a(msg, n) ^ 0x66697265656d7531ULL;
  for (int i = 0; i < 8; i++) out[i] = (uint8_t)((v >> (8 * i)) & 0xFFU);
}

static bool pb_push_varint(uint8_t *buf, size_t *len, size_t cap, uint64_t val) {
  while (val >= 0x80U) {
    if (*len >= cap) return false;
    buf[(*len)++] = (uint8_t)((val & 0x7FU) | 0x80U);
    val >>= 7;
  }
  if (*len >= cap) return false;
  buf[(*len)++] = (uint8_t)val;
  return true;
}

static bool pb_push_bytes(uint8_t *buf, size_t *len, size_t cap, uint8_t tag, const void *data, size_t n) {
  if (*len >= cap) return false;
  buf[(*len)++] = tag;
  if (!pb_push_varint(buf, len, cap, (uint64_t)n)) return false;
  if (*len + n > cap) return false;
  if (n > 0U) memcpy(buf + *len, data, n);
  *len += n;
  return true;
}

static const char k_b64url[65] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

bool femu_ea_position_encode(const femu_ea_position_t *pos, char *out, size_t out_cap) {
  uint8_t parent[512];
  size_t plen = 0U;
  if (!pb_push_bytes(parent, &plen, sizeof(parent), 0x0a, pos->location, strlen(pos->location))) return false;
  if (!pb_push_bytes(parent, &plen, sizeof(parent), 0x12, EVENTARC_SERVICE_NAME, strlen(EVENTARC_SERVICE_NAME))) return false;
  if (plen + 3U > sizeof(parent)) return false;
  parent[plen++] = 0x18;
  parent[plen++] = 0x01;
  parent[plen++] = 0x20;
  if (!pb_push_varint(parent, &plen, sizeof(parent), pos->project_number)) return false;
  if (!pb_push_bytes(parent, &plen, sizeof(parent), 0x2a, "channels", 8U)) return false;

  uint8_t inner[1024];
  size_t ilen = 0U;
  if (!pb_push_bytes(inner, &ilen, sizeof(inner), 0x0a, parent, plen)) return false;
  if (!pb_push_bytes(inner, &ilen, sizeof(inner), 0x12, pos->id, strlen(pos->id))) return false;
  if (!pb_push_bytes(inner, &ilen, sizeof(inner), 0x1a, pos->uid, strlen(pos->uid))) return false;
  uint8_t sum[8];
  token_checksum(inner, ilen, sum);
  if (ilen + 9U > sizeof(inner)) return false;
  inner[ilen++] = 0x21;
  memcpy(inner + ilen, sum, 8U);
  ilen += 8U;

  uint8_t msg[1100];
  size_t mlen = 0U;
  if (!pb_push_bytes(msg, &mlen, sizeof(msg), 0x0a, inner, ilen)) return false;

  size_t wi = 0U;
  for (size_t i = 0U; i < mlen; i += 3U) {
    size_t rem = mlen - i;
    size_t chunk = rem >= 3U ? 3U : rem;
    uint32_t acc = 0U;
    for (size_t j = 0U; j < chunk; j++) acc |= ((uint32_t)msg[i + j]) << (16U - 8U * j);
    for (size_t j = 0U; j <= chunk; j++) {
      if (wi + 1U >= out_cap) return false;
      out[wi++] = k_b64url[(acc >> (18U - 6U * j)) & 63U];
    }
  }
  out[wi] = '\0';
  return true;
}

typedef struct {
  const uint8_t *bytes;
  size_t len;
  size_t at;
} pb_reader_t;

static bool pbr_byte(pb_reader_t *r, uint8_t *out) {
  if (r->at >= r->len) return false;
  *out = r->bytes[r->at++];
  return true;
}

static bool pbr_varint(pb_reader_t *r, uint64_t *out) {
  uint64_t val = 0U;
  for (unsigned shift = 0U; shift < 70U; shift += 7U) {
    uint8_t b = 0U;
    if (!pbr_byte(r, &b)) return false;
    if (shift >= 64U && (b & 0x7FU) != 0U) return false;
    if (shift < 64U) val |= ((uint64_t)(b & 0x7FU)) << shift;
    if ((b & 0x80U) == 0U) {
      *out = val;
      return true;
    }
  }
  return false;
}

static bool pbr_field(pb_reader_t *r, uint8_t tag, const uint8_t **out_ptr, size_t *out_len) {
  uint8_t b = 0U;
  uint64_t flen = 0U;
  if (!pbr_byte(r, &b) || b != tag) return false;
  if (!pbr_varint(r, &flen) || flen > r->len - r->at) return false;
  *out_ptr = r->bytes + r->at;
  *out_len = (size_t)flen;
  r->at += (size_t)flen;
  return true;
}

static int b64url_val(uint8_t c) {
  if (c >= 'A' && c <= 'Z') return (int)(c - 'A');
  if (c >= 'a' && c <= 'z') return (int)(c - 'a' + 26);
  if (c >= '0' && c <= '9') return (int)(c - '0' + 52);
  if (c == '-') return 62;
  if (c == '_') return 63;
  return -1;
}

bool femu_ea_position_parse(const char *token, femu_ea_position_t *out) {
  memset(out, 0, sizeof(*out));
  if (!token) return false;
  size_t tlen = strlen(token);
  while (tlen > 0U && token[tlen - 1U] == '=') tlen--;
  if (tlen == 0U || (tlen % 4U) == 1U || tlen > 2048U) return false;

  uint8_t raw[1600];
  size_t rlen = 0U;
  for (size_t i = 0U; i < tlen; i += 4U) {
    size_t chunk = (tlen - i) >= 4U ? 4U : (tlen - i);
    uint32_t acc = 0U;
    for (size_t j = 0U; j < chunk; j++) {
      int v = b64url_val((uint8_t)token[i + j]);
      if (v < 0) return false;
      acc |= ((uint32_t)v) << (18U - 6U * j);
    }
    for (size_t j = 0U; j < chunk - 1U; j++) {
      if (rlen >= sizeof(raw)) return false;
      raw[rlen++] = (uint8_t)((acc >> (16U - 8U * j)) & 0xFFU);
    }
  }

  pb_reader_t r = {raw, rlen, 0U};
  const uint8_t *msg = NULL;
  size_t mlen = 0U;
  if (!pbr_field(&r, 0x0a, &msg, &mlen) || r.at != r.len || mlen < 9U) return false;
  size_t ilen = mlen - 9U;
  if (msg[ilen] != 0x21U) return false;
  uint8_t expected[8];
  token_checksum(msg, ilen, expected);
  if (memcmp(msg + ilen + 1U, expected, 8U) != 0) return false;

  pb_reader_t ri = {msg, ilen, 0U};
  const uint8_t *par = NULL, *id = NULL, *uid = NULL;
  size_t par_len = 0U, id_len = 0U, uid_len = 0U;
  if (!pbr_field(&ri, 0x0a, &par, &par_len)) return false;
  if (!pbr_field(&ri, 0x12, &id, &id_len)) return false;
  if (!pbr_field(&ri, 0x1a, &uid, &uid_len)) return false;
  if (ri.at != ri.len || id_len >= sizeof(out->id) || uid_len >= sizeof(out->uid)) return false;

  pb_reader_t rp = {par, par_len, 0U};
  const uint8_t *loc = NULL, *svc = NULL, *ch = NULL;
  size_t loc_len = 0U, svc_len = 0U, ch_len = 0U;
  uint8_t b1 = 0U, b2 = 0U, b3 = 0U;
  uint64_t pnum = 0U;
  if (!pbr_field(&rp, 0x0a, &loc, &loc_len)) return false;
  if (!pbr_field(&rp, 0x12, &svc, &svc_len)) return false;
  if (svc_len != strlen(EVENTARC_SERVICE_NAME) || memcmp(svc, EVENTARC_SERVICE_NAME, svc_len) != 0) return false;
  if (!pbr_byte(&rp, &b1) || b1 != 0x18U || !pbr_byte(&rp, &b2) || b2 != 0x01U || !pbr_byte(&rp, &b3) || b3 != 0x20U) return false;
  if (!pbr_varint(&rp, &pnum)) return false;
  if (!pbr_field(&rp, 0x2a, &ch, &ch_len) || ch_len != 8U || memcmp(ch, "channels", 8U) != 0) return false;
  if (rp.at != rp.len || loc_len >= sizeof(out->location)) return false;

  memcpy(out->location, loc, loc_len);
  out->location[loc_len] = '\0';
  out->project_number = pnum;
  memcpy(out->id, id, id_len);
  out->id[id_len] = '\0';
  memcpy(out->uid, uid, uid_len);
  out->uid[uid_len] = '\0';
  return true;
}
