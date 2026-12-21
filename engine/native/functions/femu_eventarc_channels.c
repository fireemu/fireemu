#include "femu_eventarc_channels.h"
#include "femu_eventarc_store_impl.h"
#include "femu_crypto.h"
#include "femu_eventarc_rules.h"
#include "femu_eventarc_scope.h"
#include "femu_eventarc_token.h"
#include "femu_key_index.h"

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

/* Phases as femu_ea_phase returns them; 2 is a channel being deleted. */
enum {
  EA_PHASE_CREATING = 0,
  EA_PHASE_ACTIVE = 1
};

_Static_assert(FEMU_EA_LOOKUP_READY == 1 && FEMU_EA_LOOKUP_CREATING == 2 && FEMU_EA_LOOKUP_DELETING == 3,
               "femu_ea_lookup_of returns these values");

static bool rand_u64(uint64_t *out) {
  return femu_crypto_random_bytes((uint8_t *)out, sizeof(*out));
}

static bool gen_uuid(char out[64]) {
  uint64_t hi, lo;
  if (!rand_u64(&hi) || !rand_u64(&lo)) return false;
  hi = femu_ea_uuid_upper(hi);
  lo = femu_ea_uuid_lower(lo);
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
  *out = femu_ea_topic_suffix(v);
  return true;
}

void femu_ea_rfc3339(uint64_t nanos, char out[40]) {
  time_t secs = (time_t)(nanos / FEMU_EA_NANOS_PER_SECOND);
  uint64_t frac = nanos % FEMU_EA_NANOS_PER_SECOND;
  struct tm tm_utc;
  memset(&tm_utc, 0, sizeof(tm_utc));
  /* Unsigned 64-bit nanoseconds span 1970 through 2554, always a four-digit year. */
  struct tm *utc_p = gmtime_r(&secs, &tm_utc);
  if (utc_p == NULL || strftime(out, 40U, "%Y-%m-%dT%H:%M:%S", utc_p) != 19U) {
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
  const uint8_t *s = (const uint8_t *)name;
  size_t n = strlen(name);
  if (!femu_ea_match_at(s, n, 0U, EA_LIT("projects/"))) return;
  size_t slash = femu_ea_find_byte(s, 9U, n, '/');
  size_t locations = femu_ea_find_text(s, n, slash, EA_LIT("/locations/"));
  if (locations == n) return;
  size_t loc = locations + 11U;
  size_t channels = femu_ea_find_text(s, n, loc, EA_LIT("/channels/"));
  if (channels == n) return;
  snprintf(out, 512U, "projects/%.*s/topics/eventarc-channel-%.*s-%s-%03u",
           (int)(slash - 9U), name + 9U, (int)(channels - loc), name + loc, name + channels + 10U, (unsigned)suffix);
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

static uint64_t settle(femu_ea_channel_store_t *s, uint64_t now) {
  now = femu_ea_later(now, s->now);
  s->now = now;
  if (!femu_ea_sweep_due(s->has_next_deletion, now, s->next_deletion)) return now;
  bool has_next = false;
  uint64_t next_end = 0ULL;
  size_t w = 0U;
  for (size_t i = 0U; i < s->channel_count; i++) {
    ea_ch_record_t *r = &s->channels[i];
    if (femu_ea_retires(r->deleting, now, r->delete_end)) {
      uint64_t ncap = 0U;
      if (s->retired_count == s->retired_cap && femu_ea_next_cap(s->retired_cap, 16U, SIZE_MAX / sizeof(ea_retired_t), &ncap)) {
        ea_retired_t *nr = realloc(s->retired, (size_t)ncap * sizeof(*nr));
        if (nr) {
          s->retired = nr;
          s->retired_cap = (size_t)ncap;
        }
      }
      if (s->retired_count < s->retired_cap) {
        snprintf(s->retired[s->retired_count].uid, sizeof(s->retired[s->retired_count].uid), "%s", r->uid);
        s->retired[s->retired_count].create_time = r->create_time;
        s->retired_count++;
      }
      continue;
    }
    has_next = femu_ea_earliest(has_next, next_end, r->deleting, r->delete_end, &next_end);
    if (w != i) s->channels[w] = *r;
    w++;
  }
  s->channel_count = w;
  s->has_next_deletion = has_next;
  s->next_deletion = next_end;
  return now;
}

static femu_ea_channel_view_t make_view(const ea_ch_record_t *r, uint32_t phase) {
  femu_ea_channel_view_t v;
  memset(&v, 0, sizeof(v));
  snprintf(v.name, sizeof(v.name), "%s", r->name);
  snprintf(v.uid, sizeof(v.uid), "%s", r->uid);
  v.create_time = r->create_time;
  v.update_time = femu_ea_shown_update(phase, r->create_time, r->update_time,
                                       femu_ea_sat_add(r->delete_start, UPDATE_AFTER_DELETE));
  v.active = phase != EA_PHASE_CREATING;
  if (v.active) format_topic(r->name, r->suffix, v.pubsub_topic);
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
  uint32_t ph = femu_ea_phase(now, r->ready_at, r->deleting);
  res.view = make_view(r, ph);
  res.kind = (femu_ea_lookup_kind_t)femu_ea_lookup_of(ph);
  return res;
}

bool femu_ea_channels_declare(femu_ea_channel_store_t *store, const char *name, uint64_t now) {
  now = settle(store, now);
  if (find_channel(store, name) != NULL) return true;
  if (store->channel_count == store->channel_cap) {
    uint64_t ncap = 0U;
    if (!femu_ea_next_cap(store->channel_cap, 16U, SIZE_MAX / sizeof(ea_ch_record_t), &ncap)) return false;
    ea_ch_record_t *nc = realloc(store->channels, (size_t)ncap * sizeof(*nc));
    if (!nc) return false;
    store->channels = nc;
    store->channel_cap = (size_t)ncap;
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

static bool make_op_name(const char *name, uint64_t now, char *out, size_t cap) {
  char h1[9], h2[9];
  if (!gen_hex8(h1) || !gen_hex8(h2)) return false;
  size_t parent_len = parent_of((const uint8_t *)name, strlen(name), EA_LIT("/channels/"));
  snprintf(out, cap, "%.*s/operations/operation-%llu-%013llx-%s-%s",
           (int)parent_len, name, (unsigned long long)(now / FEMU_EA_NANOS_PER_MILLI),
           (unsigned long long)(now / 1000ULL), h1, h2);
  return true;
}

static ea_op_t *alloc_op(femu_ea_channel_store_t *s) {
  if (s->op_count == s->op_cap) {
    uint64_t ncap = 0U;
    if (!femu_ea_next_cap(s->op_cap, 16U, SIZE_MAX / sizeof(ea_op_t), &ncap)) return NULL;
    ea_op_t *no = realloc(s->ops, (size_t)ncap * sizeof(*no));
    if (!no) return NULL;
    s->ops = no;
    s->op_cap = (size_t)ncap;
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
    uint64_t ncap = 0U;
    if (!femu_ea_next_cap(store->channel_cap, 16U, SIZE_MAX / sizeof(ea_ch_record_t), &ncap)) return FEMU_EA_CHANGE_FAILED;
    ea_ch_record_t *nc = realloc(store->channels, (size_t)ncap * sizeof(*nc));
    if (!nc) return FEMU_EA_CHANGE_FAILED;
    store->channels = nc;
    store->channel_cap = (size_t)ncap;
  }
  ea_op_t *op = alloc_op(store);
  if (!op) return FEMU_EA_CHANGE_FAILED;

  uint64_t end = femu_ea_sat_add(now, store->timing.create_ns);

  ea_ch_record_t *r = &store->channels[store->channel_count];
  memset(r, 0, sizeof(*r));
  if (!make_op_name(name, now, op->name, sizeof(op->name)) || !gen_uuid(r->uid) || !gen_topic_suffix(&r->suffix)) {
    store->op_count--;
    return FEMU_EA_CHANGE_FAILED;
  }
  store->channel_count++;
  snprintf(r->name, sizeof(r->name), "%s", name);
  r->create_time = femu_ea_sat_sub(now, CHANNEL_BEFORE_OPERATION);
  r->ready_at = end;
  r->update_time = femu_ea_sat_add(end, UPDATE_AFTER_READY);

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

  if (!make_op_name(name, now, op->name, sizeof(op->name))) {
    store->op_count--;
    return FEMU_EA_CHANGE_FAILED;
  }

  uint64_t base = femu_ea_later(now, r->ready_at);
  uint64_t end = femu_ea_sat_add(base, store->timing.delete_ns);
  uint64_t moved = femu_ea_sat_add(now, UPDATE_AFTER_DELETE);
  r->deleting = true;
  r->delete_start = now;
  r->delete_end = end;
  store->has_next_deletion = femu_ea_earliest(store->has_next_deletion, store->next_deletion, true, end,
                                              &store->next_deletion);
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
  uint32_t answer = femu_ea_operation_answer(now, op->end_time, op->verb == EA_VERB_CREATE, op->has_create_resp);
  bool done = answer != 0U;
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
    if (answer == 1U) {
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
  return femu_ea_record_order(ra->create_time, rb->create_time, strcmp(ra->uid, rb->uid));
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
  static const uint8_t projects[] = "projects/";
  static const uint8_t locations[] = "/locations/";
  _Static_assert(sizeof(projects) == 10U && sizeof(locations) == 12U, "prefix widths used by in_scope");
  size_t pn = strlen(project), ln = strlen(location);
  size_t mcount = 0U;
  for (size_t i = 0U; i < store->channel_count; i++) {
    const ea_ch_record_t *r = &store->channels[i];
    if (!in_scope((const uint8_t *)r->name, strlen(r->name), (const uint8_t *)project, pn,
                  (const uint8_t *)location, ln, projects, locations)) continue;
    if (!femu_ea_listing_keeps(has_after, r->create_time, after_time, has_after ? strcmp(r->uid, after_uid) : 0)) continue;
    matched[mcount++] = r;
  }
  qsort(matched, mcount, sizeof(*matched), cmp_record_ptr);
  size_t take = (size_t)femu_ea_page_take(mcount, limit, &res.more);
  if (take > 0U) {
    res.items = malloc(take * sizeof(*res.items));
    if (!res.items) {
      free(matched);
      res.oom = true;
      return res;
    }
    for (size_t i = 0U; i < take; i++) {
      res.items[i] = make_view(matched[i], femu_ea_phase(now, matched[i]->ready_at, matched[i]->deleting));
    }
    res.count = take;
  }
  free(matched);
  return res;
}

/* --- Page tokens & FNV-1a project number --- */

/* The checksum of a page token body: FNV-1a mixed with "fireemu1", written little endian by femu_ea_le64_put. */
#define EA_TOKEN_CHECKSUM(msg, n) (femu_key_index_hash(EA_FNV_OFFSET, (msg), (n)) ^ 0x66697265656d7531ULL)

bool femu_ea_position_encode(const femu_ea_position_t *pos, char *out, size_t out_cap) {
  static const uint8_t service[] = EVENTARC_SERVICE_NAME;
  static const uint8_t collection[] = "channels";
  uint8_t parent[512];
  size_t plen = 0U;
  if (!femu_ea_field_put(parent, sizeof(parent), plen, 0x0a, (const uint8_t *)pos->location, strlen(pos->location),
                         &plen) ||
      !femu_ea_field_put(parent, sizeof(parent), plen, 0x12, service, sizeof(service) - 1U, &plen)) {
    return false;
  }
  if (plen + 3U > sizeof(parent)) return false;
  parent[plen++] = 0x18;
  parent[plen++] = 0x01;
  parent[plen++] = 0x20;
  if (!femu_ea_varint_put(parent, sizeof(parent), plen, pos->project_number, &plen)) return false;
  if (!femu_ea_field_put(parent, sizeof(parent), plen, 0x2a, collection, sizeof(collection) - 1U, &plen)) return false;

  uint8_t inner[1024];
  size_t ilen = 0U;
  if (!femu_ea_field_put(inner, sizeof(inner), ilen, 0x0a, parent, plen, &ilen) ||
      !femu_ea_field_put(inner, sizeof(inner), ilen, 0x12, (const uint8_t *)pos->id, strlen(pos->id), &ilen) ||
      !femu_ea_field_put(inner, sizeof(inner), ilen, 0x1a, (const uint8_t *)pos->uid, strlen(pos->uid), &ilen)) {
    return false;
  }
  if (ilen + 9U > sizeof(inner)) return false;
  uint8_t sum[8];
  femu_ea_le64_put(EA_TOKEN_CHECKSUM(inner, ilen), sum);
  inner[ilen++] = 0x21;
  memcpy(inner + ilen, sum, 8U);
  ilen += 8U;

  uint8_t msg[1100];
  size_t mlen = 0U;
  if (!femu_ea_field_put(msg, sizeof(msg), mlen, 0x0a, inner, ilen, &mlen)) return false;

  _Static_assert(sizeof(msg) <= 1100U, "maximum message size accepted by femu_ea_token_encode");
  return femu_ea_token_encode(msg, mlen, (uint8_t *)out, out_cap);
}

bool femu_ea_position_parse(const char *token, femu_ea_position_t *out) {
  static const uint8_t service[] = EVENTARC_SERVICE_NAME;
  memset(out, 0, sizeof(*out));
  if (!token) return false;
  const uint8_t *t = (const uint8_t *)token;
  size_t tlen = femu_ea_trim_end(t, strlen(token), '=');
  uint8_t raw[1600];
  size_t rlen = femu_ea_token_decode(t, tlen, raw, sizeof(raw));
  if (!rlen) return false;

  /* Field 1 holds the body, a 0x21 key and the eight checksum bytes of the body. */
  size_t msg = 0U, mlen = 0U;
  if (!femu_ea_field_get(raw, rlen, 0U, 0x0a, &msg, &mlen) || msg + mlen != rlen || mlen < 9U) return false;
  const uint8_t *body = raw + msg;
  size_t ilen = mlen - 9U;
  uint8_t expected[8];
  femu_ea_le64_put(EA_TOKEN_CHECKSUM(body, ilen), expected);
  if (body[ilen] != 0x21U || !femu_ea_bytes_equal(body + ilen + 1U, expected, 8U)) return false;

  size_t par = 0U, par_len = 0U, id = 0U, id_len = 0U, uid = 0U, uid_len = 0U;
  if (!femu_ea_field_get(body, ilen, 0U, 0x0a, &par, &par_len) ||
      !femu_ea_field_get(body, ilen, par + par_len, 0x12, &id, &id_len) ||
      !femu_ea_field_get(body, ilen, id + id_len, 0x1a, &uid, &uid_len)) {
    return false;
  }
  if (uid + uid_len != ilen || id_len >= sizeof(out->id) || uid_len >= sizeof(out->uid)) return false;

  /* The parent: location, service, two varint fields (3 is 1, 4 the project number), collection. */
  static const uint8_t fixed[] = {0x18, 0x01, 0x20};
  const uint8_t *p = body + par;
  size_t loc = 0U, loc_len = 0U, svc = 0U, svc_len = 0U, ch = 0U, ch_len = 0U, next = 0U;
  uint64_t pnum = 0U;
  if (!femu_ea_field_get(p, par_len, 0U, 0x0a, &loc, &loc_len) ||
      !femu_ea_field_get(p, par_len, loc + loc_len, 0x12, &svc, &svc_len) ||
      !femu_ea_same_text(p + svc, svc_len, service, sizeof(service) - 1U) ||
      !femu_ea_match_at(p, par_len, svc + svc_len, fixed, sizeof(fixed)) ||
      !femu_ea_varint_get(p, par_len, svc + svc_len + sizeof(fixed), &pnum, &next) ||
      !femu_ea_field_get(p, par_len, next, 0x2a, &ch, &ch_len) ||
      !femu_ea_same_text(p + ch, ch_len, (const uint8_t *)"channels", 8U)) {
    return false;
  }
  if (ch + ch_len != par_len || loc_len >= sizeof(out->location)) return false;

  memcpy(out->location, p + loc, loc_len);
  out->location[loc_len] = '\0';
  out->project_number = pnum;
  memcpy(out->id, body + id, id_len);
  out->id[id_len] = '\0';
  memcpy(out->uid, body + uid, uid_len);
  out->uid[uid_len] = '\0';
  return true;
}
