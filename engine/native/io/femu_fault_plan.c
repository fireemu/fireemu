#include "pal.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

static inline uint64_t femu_fault_delay_sum(uint64_t total, uint64_t seconds)
  _ensures(return == (seconds > 18446744073709551615ULL - total ? 18446744073709551615ULL : total + seconds))
{
  if (seconds > UINT64_MAX - total) return UINT64_MAX;
  return total + seconds;
}

/* Held attempts do not move the daemon clock. */
static inline uint64_t femu_fault_clock_seconds(bool background, uint64_t delay)
  _requires(delay <= 18446744073709551615ULL)
  _ensures(return == (background || delay > 9223372036854775807ULL ? 0 : delay))
  _ensures(return <= 9223372036854775807ULL)
{
  if (background || delay > 9223372036854775807ULL) return 0U;
  return delay;
}

/* Only a successful virtual clock move can replace the request timestamp. */
static inline bool femu_fault_commit_time(bool moved, bool commit, uint64_t seconds)
  _requires(seconds <= 9223372036854775807ULL)
  _ensures(return == (moved && commit && seconds > 0))
{
  return moved && commit && seconds > 0U;
}

/* Oldest retained match from this operation, even if it filled the ring. */
static inline size_t femu_fault_first_match(size_t count, size_t matched)
  _requires(count <= 1000U)
  _ensures(return == (matched >= count ? 0 : count - matched))
{
  if (matched >= count) return 0U;
  return count - matched;
}

/* Count one more, saturating at the largest uint64. */
uint64_t femu_fault_increment(uint64_t value)
  _ensures(value < 18446744073709551615ULL ==> return == value + 1)
  _ensures(value == 18446744073709551615ULL ==> return == value)
{
  if (value < 18446744073709551615ULL) return value + 1U;
  return value;
}

/* The ring slot of the `i`-th fired record after `start` in a history of 1000 records. */
static inline size_t femu_fault_slot(size_t start, size_t i)
  _requires(start < 1000 && i < 1000)
  _ensures(return < 1000 && return == (start + i) % 1000)
{
  return (start + i) % 1000U;
}

/* The words of an action type: "returnError", "delay", "duplicate". */
#define FEMU_FAULT_RETURN_ERROR(s) ((s)[0] == 114 && (s)[1] == 101 && (s)[2] == 116 && (s)[3] == 117 && (s)[4] == 114 && \
  (s)[5] == 110 && (s)[6] == 69 && (s)[7] == 114 && (s)[8] == 114 && (s)[9] == 111 && (s)[10] == 114)
#define FEMU_FAULT_DELAY(s) ((s)[0] == 100 && (s)[1] == 101 && (s)[2] == 108 && (s)[3] == 97 && (s)[4] == 121)
#define FEMU_FAULT_DUPLICATE(s) ((s)[0] == 100 && (s)[1] == 117 && (s)[2] == 112 && (s)[3] == 108 && (s)[4] == 105 && \
  (s)[5] == 99 && (s)[6] == 97 && (s)[7] == 116 && (s)[8] == 101)

/* How a fired action is labelled: 1 returnError (also for a missing or null type, which matches any word), 2 delay,
 * 3 duplicate, 0 any other type, written as its text. */
static inline uint8_t femu_fault_action_kind(bool any, _array const uint8_t *type, size_t len)
  _requires(type._length == len)
  _ensures(return <= 3)
  _ensures(return == (any ? 1 : (len == 11 && FEMU_FAULT_RETURN_ERROR(type)) ? 1 :
                      (len == 5 && FEMU_FAULT_DELAY(type)) ? 2 : (len == 9 && FEMU_FAULT_DUPLICATE(type)) ? 3 : 0))
{
  if (any) return 1U;
  if (len == 11U && FEMU_FAULT_RETURN_ERROR(type)) return 1U;
  if (len == 5U && FEMU_FAULT_DELAY(type)) return 2U;
  if (len == 9U && FEMU_FAULT_DUPLICATE(type)) return 3U;
  return 0U;
}

/* The words of the action types that break the connection or the runner. */
#define FEMU_FAULT_CONFLICT(s) ((s)[0] == 116 && (s)[1] == 114 && (s)[2] == 97 && (s)[3] == 110 && (s)[4] == 115 && (s)[5] == 97 && \
  (s)[6] == 99 && (s)[7] == 116 && (s)[8] == 105 && (s)[9] == 111 && (s)[10] == 110 && (s)[11] == 67 && \
  (s)[12] == 111 && (s)[13] == 110 && (s)[14] == 102 && (s)[15] == 108 && (s)[16] == 105 && (s)[17] == 99 && \
  (s)[18] == 116)
#define FEMU_FAULT_DROP(s) ((s)[0] == 100 && (s)[1] == 114 && (s)[2] == 111 && (s)[3] == 112 && (s)[4] == 67 && (s)[5] == 111 && \
  (s)[6] == 110 && (s)[7] == 110 && (s)[8] == 101 && (s)[9] == 99 && (s)[10] == 116 && (s)[11] == 105 && \
  (s)[12] == 111 && (s)[13] == 110)
#define FEMU_FAULT_DEAD_LETTER(s) ((s)[0] == 100 && (s)[1] == 101 && (s)[2] == 97 && (s)[3] == 100 && (s)[4] == 76 && (s)[5] == 101 && \
  (s)[6] == 116 && (s)[7] == 116 && (s)[8] == 101 && (s)[9] == 114)
#define FEMU_FAULT_CRASH(s) ((s)[0] == 99 && (s)[1] == 114 && (s)[2] == 97 && (s)[3] == 115 && (s)[4] == 104 && (s)[5] == 82 && \
  (s)[6] == 117 && (s)[7] == 110 && (s)[8] == 110 && (s)[9] == 101 && (s)[10] == 114)
#define FEMU_FAULT_TIMEOUT(s) ((s)[0] == 116 && (s)[1] == 105 && (s)[2] == 109 && (s)[3] == 101 && (s)[4] == 111 && (s)[5] == 117 && \
  (s)[6] == 116)

/* How a fired action that is none of the three above refuses the operation: 1 transactionConflict, 2 dropConnection,
 * 3 deadLetter, 4 crashRunner, 5 timeout, 0 any other type. */
static inline uint8_t femu_fault_break_kind(_array const uint8_t *type, size_t len)
  _requires(type._length == len)
  _ensures(return <= 5)
  _ensures((return == 1) == (len == 19 && FEMU_FAULT_CONFLICT(type)))
  _ensures((return == 2) == (len == 14 && FEMU_FAULT_DROP(type)))
  _ensures((return == 3) == (len == 10 && FEMU_FAULT_DEAD_LETTER(type)))
  _ensures((return == 4) == (len == 11 && FEMU_FAULT_CRASH(type)))
  _ensures((return == 5) == (len == 7 && FEMU_FAULT_TIMEOUT(type)))
{
  if (len == 19U) {
    if (FEMU_FAULT_CONFLICT(type)) return 1U;
    return 0U;
  }
  if (len == 14U) {
    if (FEMU_FAULT_DROP(type)) return 2U;
    return 0U;
  }
  if (len == 10U) {
    if (FEMU_FAULT_DEAD_LETTER(type)) return 3U;
    return 0U;
  }
  if (len == 11U) {
    if (FEMU_FAULT_CRASH(type)) return 4U;
    return 0U;
  }
  if (len == 7U) {
    if (FEMU_FAULT_TIMEOUT(type)) return 5U;
    return 0U;
  }
  return 0U;
}

#define FEMU_FAULT_NOTHING 0U
#define FEMU_FAULT_COPIES 1U
#define FEMU_FAULT_DELAYS 2U
#define FEMU_FAULT_RETURNS 3U
#define FEMU_FAULT_BREAKS 4U

/* What one fired rule does to the operation. The first refusal stands, except for functions.invoke, where a later rule
 * replaces it; a `count` duplicates whatever the type says; a missing or null type (`any`) delays. `kind` is
 * femu_fault_action_kind's. */
static inline uint8_t femu_fault_effect(bool refused, bool invoke, uint64_t copies, bool any, uint8_t kind)
  _ensures(return <= 4)
  _ensures((return == 0) == (refused && !invoke))
  _ensures((return == 1) == ((!refused || invoke) && copies > 0))
  _ensures((return == 2) == ((!refused || invoke) && copies == 0 && (any || kind == 2)))
  _ensures((return == 3) == ((!refused || invoke) && copies == 0 && !any && kind == 1))
{
  if (refused && !invoke) return FEMU_FAULT_NOTHING;
  if (copies > 0U) return FEMU_FAULT_COPIES;
  if (any || kind == 2U) return FEMU_FAULT_DELAYS;
  if (kind == 1U) return FEMU_FAULT_RETURNS;
  return FEMU_FAULT_BREAKS;
}

/* Makes room for one more fired record and returns its slot: a full history gives up its oldest record, counted in
 * `dropped`. */
static inline size_t femu_fault_ring_add(size_t *start, size_t *count, uint64_t *dropped)
  _requires(*start < 1000 && *count <= 1000)
  _ensures(*start < 1000 && *count <= 1000 && return < 1000)
  _ensures(_old(*count) < 1000 ==> *start == _old(*start) && *count == _old(*count) + 1 && *dropped == _old(*dropped))
  _ensures(_old(*count) < 1000 ==> return == (_old(*start) + _old(*count)) % 1000)
  _ensures(_old(*count) == 1000 ==> *start == (_old(*start) + 1) % 1000 && *count == 1000 && return == _old(*start))
  _ensures(_old(*count) == 1000 && _old(*dropped) < 18446744073709551615ULL ==> *dropped == _old(*dropped) + 1)
  _ensures(_old(*count) == 1000 && _old(*dropped) == 18446744073709551615ULL ==> *dropped == _old(*dropped))
{
  size_t first = *start;
  size_t held = *count;
  if (held < 1000U) {
    *count = held + 1U;
    return femu_fault_slot(first, held);
  }
  *start = femu_fault_slot(first, 1U);
  *dropped = femu_fault_increment(*dropped);
  return first;
}

#define FEMU_FAULT_DIGIT(c) ((c) >= 48 && (c) <= 57)

/* The HTTP status a code of three digits names (100 to 999), 0 for any other code. */
static inline uint16_t femu_fault_http_code(_array const uint8_t *code, size_t len)
  _requires(code._length == len)
  _ensures((return != 0) == (len == 3 && FEMU_FAULT_DIGIT(code[0]) && FEMU_FAULT_DIGIT(code[1]) && FEMU_FAULT_DIGIT(code[2]) && code[0] != 48))
  _ensures(return != 0 ==> return == 100 * (code[0] - 48) + 10 * (code[1] - 48) + (code[2] - 48))
{
  if (len != 3U) return 0U;
  uint8_t a = code[0];
  uint8_t b = code[1];
  uint8_t c = code[2];
  if (!FEMU_FAULT_DIGIT(a) || !FEMU_FAULT_DIGIT(b) || !FEMU_FAULT_DIGIT(c) || a == 48U) return 0U;
  return (uint16_t)(100U * ((uint32_t)a - 48U) + 10U * ((uint32_t)b - 48U) + ((uint32_t)c - 48U));
}

#ifndef C2PULSE
#include "femu_format.h"
#include "femu_text_fit.h"
#include "femu_fault_plan.h"
#include "femu_server.h"
#include "femu_control_diagnostics.h"
#include "femu_json.h"
#include <strings.h>

#define HISTORY 1000U
_Static_assert(HISTORY == 1000U, "femu_fault_slot assumes a history of 1000 records");

typedef struct counter {
  struct counter *next;
  uint64_t value;
  char key[];
} counter_t;

typedef struct {
  const char *operation, *function;
  uint64_t occurrence, local;
  size_t rule_index;
  femu_i128_t before, after;
} record_t;

struct femu_fault_plan {
  femu_arena_t arena;
  femu_json_val_t root;
  char *json;
  counter_t *counters;
  size_t start, count;
  uint64_t dropped;
  record_t records[HISTORY];
};

static const femu_json_val_t *field(const femu_json_val_t *v, const char *name) {
  return femu_json_object_get(v, femu_slice_from_cstr(name));
}

static uint64_t number(const femu_json_val_t *v) {
  if (!v) return 0;
  if (v->kind == FEMU_JSON_UINT64) return v->u.uint64_val;
  return v->kind == FEMU_JSON_INT64 ? (uint64_t)v->u.int64_val : 0;
}

static bool matches(const femu_json_val_t *v, const char *value) {
  return !v || v->kind == FEMU_JSON_NULL ||
         (value && v->kind == FEMU_JSON_STRING && femu_slice_eq(v->u.str_val, femu_slice_from_cstr(value)));
}

void femu_fault_destroy(femu_fault_plan_t *p) {
  if (!p) return;
  while (p->counters) {
    counter_t *c = p->counters;
    p->counters = c->next;
    free(c);
  }
  femu_arena_destroy(&p->arena);
  free(p->json);
  free(p);
}

femu_fault_plan_t *femu_fault_create(const char *json) {
  femu_fault_plan_t *p = calloc(1, sizeof(*p));
  if (!p) return NULL;
  size_t n = strlen(json);
  p->json = malloc(n + 1);
  if (p->json) memcpy(p->json, json, n + 1);
  if (!p->json || n > (SIZE_MAX - 4096) / 16 || !femu_arena_init(&p->arena, n * 16 + 4096) ||
      femu_json_parse_preserve_number_kinds(femu_slice_from_cstr(p->json), &p->arena, &p->root) != FEMU_JSON_OK ||
      !field(&p->root, "rules") || field(&p->root, "rules")->kind != FEMU_JSON_ARRAY) {
    femu_fault_destroy(p);
    return NULL;
  }
  return p;
}


static counter_t *counter(femu_fault_plan_t *p, const char *key) {
  counter_t **slot = &p->counters;
  while (*slot && strcmp((*slot)->key, key) < 0) slot = &(*slot)->next;
  if (*slot && !strcmp((*slot)->key, key)) return *slot;
  size_t n = strlen(key) + 1;
  counter_t *c = calloc(1, sizeof(*c) + n);
  if (!c) return NULL;
  memcpy(c->key, key, n);
  c->next = *slot;
  *slot = c;
  return c;
}

bool femu_fault_clone(const femu_fault_plan_t *source, femu_fault_plan_t **out) {
  *out = NULL;
  if (!source) return true;
  femu_fault_plan_t *copy = femu_fault_create(source->json);
  if (!copy) return false;
  counter_t **tail = &copy->counters;
  for (const counter_t *c = source->counters; c; c = c->next) {
    size_t n = strlen(c->key) + 1;
    counter_t *next = malloc(sizeof(*next) + n);
    if (!next) goto fail;
    next->value = c->value;
    next->next = NULL;
    memcpy(next->key, c->key, n);
    *tail = next;
    tail = &next->next;
  }
  copy->start = source->start;
  copy->count = source->count;
  copy->dropped = source->dropped;
  /* Records borrow counter keys. Rebind both names, including the function suffix of op|fn. */
  for (size_t i = 0; i < source->count; i++) {
    size_t slot = femu_fault_slot(source->start, i);
    const record_t *r = &source->records[slot];
    record_t *dest = &copy->records[slot];
    *dest = *r;
    counter_t *op = counter(copy, r->operation);
    if (!op) goto fail;
    dest->operation = op->key;
    if (r->function) {
      size_t offset = strlen(r->operation) + 1;
      counter_t *local = counter(copy, r->function - offset);
      if (!local) goto fail;
      dest->function = local->key + offset;
    }
  }
  *out = copy;
  return true;
fail:
  femu_fault_destroy(copy);
  return false;
}

static uint64_t string_bytes(const femu_json_val_t *object, const char *key) {
  const femu_json_val_t *value = field(object, key);
  return value && value->kind == FEMU_JSON_STRING ? value->u.str_val.len : 0;
}

/* FaultState::retained_bytes on a 64-bit clone uses compact vectors and strings. */
uint64_t femu_fault_snapshot_bytes(const femu_fault_plan_t *p) {
  if (!p) return 0;
  const femu_json_val_t *rules = field(&p->root, "rules");
  uint64_t bytes = 0;
  for (size_t i = 0; i < rules->u.array_val.count; i++) {
    const femu_json_val_t *rule = &rules->u.array_val.items[i], *match = field(rule, "match");
    bytes += 112 + string_bytes(match, "operation") + string_bytes(match, "function") +
             string_bytes(match, "eventType") + string_bytes(field(rule, "action"), "code");
  }
  for (const counter_t *c = p->counters; c; c = c->next) bytes += 128 + 32 + strlen(c->key);
  for (size_t i = 0; i < p->count; i++) {
    const record_t *record = &p->records[femu_fault_slot(p->start, i)];
    const femu_json_val_t *rule = &rules->u.array_val.items[record->rule_index];
    bytes += 96 + strlen(record->operation) + (record->function ? strlen(record->function) : 0) +
             string_bytes(field(rule, "action"), "code");
  }
  return bytes;
}

static void quote(femu_sbuf_t *b, const char *s) {
  if (s) femu_sbuf_put_json_str(b, femu_slice_from_cstr(s));
  else femu_sbuf_puts(b, "null");
}

void femu_fault_report(const femu_fault_plan_t *p, femu_sbuf_t *b) {
  femu_sbuf_puts(b, p ? p->json : "null");
  femu_sbuf_puts(b, ",\"fired\":[");
  char text[128];
  for (size_t i = 0; p && i < p->count; i++) {
    const record_t *r = &p->records[femu_fault_slot(p->start, i)];
    if (i) femu_sbuf_put_byte(b, ',');
    femu_sbuf_puts(b, "{\"operation\":");
    quote(b, r->operation);
    snprintf(text, sizeof(text), ",\"occurrence\":%" PRIu64 ",\"functionOccurrence\":", r->occurrence);
    femu_sbuf_puts(b, text);
    snprintf(text, sizeof(text), "%" PRIu64, r->local);
    femu_sbuf_puts(b, r->function ? text : "null");
    femu_sbuf_puts(b, ",\"function\":");
    quote(b, r->function);
    femu_sbuf_puts(b, ",\"action\":");
    const femu_json_val_t *rules = field(&p->root, "rules");
    const femu_json_val_t *action = field(&rules->u.array_val.items[r->rule_index], "action");
    const femu_json_val_t *type = field(action, "type");
    bool typed = type != NULL && type->kind == FEMU_JSON_STRING;
    uint8_t kind = femu_fault_action_kind(type == NULL || type->kind == FEMU_JSON_NULL, typed ? type->u.str_val.ptr : NULL,
                                          typed ? type->u.str_val.len : 0U);
    if (kind == 1U) {
      femu_slice_t code = field(action, "code")->u.str_val;
      static const char prefix[] = "returnError ";
      size_t len = sizeof(prefix) - 1 + code.len;
      uint8_t *label = femu_arena_alloc(b->arena, len);
      if (!label) { b->oom = true; return; }
      memcpy(label, prefix, sizeof(prefix) - 1);
      memcpy(label + sizeof(prefix) - 1, code.ptr, code.len);
      femu_sbuf_put_json_str(b, femu_slice_from_bytes(label, len));
    } else if (kind == 2U) {
      snprintf(text, sizeof(text), "delay %" PRIu64 "s", number(field(action, "seconds")));
      quote(b, text);
      char before[FEMU_RFC3339_MAX_BYTES], after[FEMU_RFC3339_MAX_BYTES];
      femu_sbuf_puts(b, ",\"before\":");
      quote(b, femu_format_control_instant(r->before, before) == FEMU_CLOCK_OK ? before : NULL);
      femu_sbuf_puts(b, ",\"after\":");
      quote(b, femu_format_control_instant(r->after, after) == FEMU_CLOCK_OK ? after : NULL);
    } else if (kind == 3U) {
      snprintf(text, sizeof(text), "duplicate x%" PRIu64, number(field(action, "count")));
      quote(b, text);
    } else femu_sbuf_put_json_str(b, type->u.str_val);
    femu_sbuf_put_byte(b, '}');
  }
  snprintf(text, sizeof(text), "],\"droppedFired\":%" PRIu64 ",\"counters\":{", p ? p->dropped : UINT64_C(0));
  femu_sbuf_puts(b, text);
  for (counter_t *c = p ? p->counters : NULL; c; c = c->next) {
    quote(b, c->key);
    snprintf(text, sizeof(text), ":%" PRIu64 "%s", c->value, c->next ? "," : "");
    femu_sbuf_puts(b, text);
  }
  femu_sbuf_puts(b, "}}");
}

static void failure(femu_fault_t *out, const char *code, bool numeric) {
  static const uint16_t statuses[] = {200,499,500,400,504,404,409,403,429,400,409,400,501,500,503,500,401};
  unsigned g = 2;
  for (unsigned i = 1; i < sizeof(femu_fault_codes)/sizeof(*femu_fault_codes); i++) if (!strcasecmp(femu_fault_codes[i], code)) g = i;
  out->grpc = g;
  out->status = femu_fault_codes[g];
  out->http = statuses[g];
  uint16_t http = numeric ? femu_fault_http_code((const uint8_t *)code, strlen(code)) : 0U;
  if (http != 0U) out->http = http;
}

femu_fault_t femu_fault_decide(femu_services_t *svc, femu_slice_t project, const char *op,
                               const char *fn, const char *event) {
  femu_fault_t out = {0};
  femu_server_t *srv = svc->fault_server;
  if (!srv || !op || (svc->fault_retry && !strncmp(op, "firestore.", 10))) return out;
  femu_fault_plan_t *p = femu_fault_lookup(srv->sessions, project);
  if (!p) return out;
  char key[512];
  int n = snprintf(key, sizeof(key), "%s|%s", op, fn ? fn : "");
  counter_t *global = counter(p, op);
  counter_t *local = fn && n > 0 && (size_t)n < sizeof(key) ? counter(p, key) : NULL;
  if (!global || (fn && !local)) {
    failure(&out, "INTERNAL", false);
    out.message = "fault plan: counter allocation failed";
    return out;
  }
  global->value = femu_fault_increment(global->value);
  if (local) local->value = femu_fault_increment(local->value);
  const femu_json_val_t *rules = field(&p->root, "rules");
  bool storage = !strncmp(op, "storage.", 8);
  bool invoke = !strcmp(op, "functions.invoke");
  bool background = invoke && event != NULL;
  size_t matched = 0;
  bool delay_rule = false;
  for (size_t i = 0; i < rules->u.array_val.count; i++) {
    const femu_json_val_t *rule = &rules->u.array_val.items[i], *m = field(rule, "match");
    const femu_json_val_t *f = field(m, "function");
    uint64_t nth = number(field(m, "nth"));
    if (!matches(field(m, "operation"), op) || !matches(f, fn) || !matches(field(m, "eventType"), event) ||
        !femu_fault_occurrence(local && f && f->kind == FEMU_JSON_STRING, nth, global->value, local ? local->value : 0)) continue;
    const femu_json_val_t *a = field(rule, "action"), *type = field(a, "type");
    uint64_t seconds = number(field(a, "seconds")), copies = number(field(a, "count"));
    bool any = type == NULL || type->kind == FEMU_JSON_NULL;
    femu_slice_t word = !any && type->kind == FEMU_JSON_STRING ? type->u.str_val : femu_slice_from_bytes(NULL, 0U);
    record_t *r = &p->records[femu_fault_ring_add(&p->start, &p->count, &p->dropped)];
    matched++;
    r->operation = global->key;
    r->occurrence = global->value;
    r->local = local ? local->value : 0;
    r->function = local ? local->key + strlen(op) + 1 : NULL;
    r->rule_index = i;
    uint8_t kind = femu_fault_action_kind(any, word.ptr, word.len);
    delay_rule |= kind == 2U;
    uint8_t effect = femu_fault_effect(out.http != 0U, invoke, copies, any, kind);
    if (effect == FEMU_FAULT_COPIES) out.copies += (unsigned)copies;
    if (effect == FEMU_FAULT_DELAYS) {
      out.delay = background ? seconds : femu_fault_delay_sum(out.delay, seconds);
    }
    if (effect < FEMU_FAULT_RETURNS) continue;
    bool returns = effect == FEMU_FAULT_RETURNS;
    uint8_t broken = femu_fault_break_kind(word.ptr, word.len);
    femu_slice_t code = returns ? field(a, "code")->u.str_val : femu_slice_from_cstr("");
    size_t capacity = 256 + 2 * code.len;
    char *msg = femu_arena_alloc(&srv->scratch_arena, capacity);
    out.message = msg ? msg : "fault plan: injected failure";
    out.drop = false;
    out.dead_letter = false;
    if (returns) {
      char status[32] = "";
      if (code.len != 0U && femu_text_fit(code.ptr, code.len, sizeof(status)) == 0U) memcpy(status, code.ptr, code.len);
      failure(&out, status, storage || invoke);
      if (msg) snprintf(msg, capacity, "fault plan: %s returns %s", invoke && fn ? fn : op, femu_visible_text(&srv->scratch_arena, code));
    } else if (broken == 1U) {
      failure(&out, "ABORTED", storage);
      if (storage) out.http = 412;
      if (msg) snprintf(msg, 256, "fault plan: %s conflicts%s", op, storage ? "" : " (ABORTED)");
    } else {
      out.drop = broken == 2U;
      out.dead_letter = broken == 3U;
      out.crash |= broken == 4U;
      failure(&out, broken == 5U ? "DEADLINE_EXCEEDED" : "UNAVAILABLE", storage);
      if (msg) {
        if (out.drop) snprintf(msg, capacity, "fault plan: connection dropped during %s", op);
        else if (out.dead_letter) snprintf(msg, capacity, "fault plan: dead letter");
        else if (out.crash) snprintf(msg, capacity, "fault plan: the runner crashed while serving %s", fn ? fn : op);
        else snprintf(msg, capacity, "fault plan: %s timed out", op);
      }
    }
  }
  if (delay_rule) {
    femu_i128_t before;
    int64_t seconds = (int64_t)femu_fault_clock_seconds(background, out.delay);
    bool moved = femu_server_fault_delay(srv, seconds, &before, &out.after);
    out.delayed_commit = femu_fault_commit_time(moved, !strcmp(op, "firestore.commit"), (uint64_t)seconds);
    /* Additive delays move the clock once. All matches share that operation's interval. */
    for (size_t i = femu_fault_first_match(p->count, matched); i < p->count; i++) {
      record_t *record = &p->records[femu_fault_slot(p->start, i)];
      record->before = before;
      record->after = out.after;
    }
  }
  return out;
}

#endif /* !C2PULSE */
