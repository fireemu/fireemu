/* The rules loaded for each namespace, and `auth` (access.rs). See femu_rtdb_rules_store.h. */

#include "femu_rtdb_rules_store.h"

#include "femu_rtdb_coverage.h"
#include <stdlib.h>
#include <string.h>

typedef struct {
  uint8_t *ns;
  size_t ns_len;
  uint8_t *text;
  size_t text_len;
  femu_rtdb_rules_t *rules;
} loaded_t;

struct femu_rtdb_rules_store {
  loaded_t *items;
  size_t count;
  size_t cap;
};

femu_rtdb_rules_store_t *femu_rtdb_rules_store_create(void) {
  return (femu_rtdb_rules_store_t *)calloc(1U, sizeof(femu_rtdb_rules_store_t));
}

static void free_histogram(histogram_t *h) {
  while (h->first != NULL) {
    coverage_entry_t *entry = h->first;
    h->first = entry->next;
    free(entry);
  }
}

/* Diagnostic allocation failure must never change a rules decision. */
static void observations(femu_rtdb_rules_level_t *level, bool enable) {
  if (level == NULL) return;
  femu_rtdb_rules_rule_t *rules[] = {level->read, level->write, level->validate};
  for (size_t i = 0; i < 3; i++) {
    femu_rtdb_rules_rule_t *rule = rules[i];
    if (rule == NULL) continue;
    if (enable) {
      if (rule->observations == NULL && rule->node_count > 0U) {
        rule->observations = calloc(rule->node_count, sizeof(observation_t));
      }
    } else if (rule->observations != NULL) {
      for (size_t j = 0; j < rule->node_count; j++) {
        observation_t *o = &rule->observations[j];
        free_histogram(&o->result);
        free_histogram(&o->name);
        free_histogram(&o->prefix);
      }
      free(rule->observations);
      rule->observations = NULL;
    }
  }
  for (size_t i = 0; i < level->child_count; i++) observations(level->children[i].level, enable);
}

static bool observations_complete(const femu_rtdb_rules_level_t *level) {
  if (level == NULL) return true;
  const femu_rtdb_rules_rule_t *rules[] = {level->read, level->write, level->validate};
  for (size_t i = 0; i < 3; i++) {
    if (rules[i] != NULL && rules[i]->node_count > 0U && rules[i]->observations == NULL) return false;
  }
  for (size_t i = 0; i < level->child_count; i++) {
    if (!observations_complete(level->children[i].level)) return false;
  }
  return true;
}

void femu_rtdb_rules_store_destroy(femu_rtdb_rules_store_t *store) {
  if (store == NULL) return;
  for (size_t i = 0U; i < store->count; i++) {
    free(store->items[i].ns);
    free(store->items[i].text);
    observations(store->items[i].rules->root, false);
    femu_rtdb_rules_free(store->items[i].rules);
  }
  free(store->items);
  free(store);
}

static loaded_t *find(const femu_rtdb_rules_store_t *store, femu_slice_t ns) {
  for (size_t i = 0U; i < store->count; i++) {
    loaded_t *at = &store->items[i];
    if (at->ns_len == ns.len && (ns.len == 0U || memcmp(at->ns, ns.ptr, ns.len) == 0)) return at;
  }
  return NULL;
}

const femu_rtdb_rules_t *femu_rtdb_rules_store_get(const femu_rtdb_rules_store_t *store, femu_slice_t ns,
                                                   femu_slice_t *text) {
  const loaded_t *at = store != NULL ? find(store, ns) : NULL;
  if (at == NULL) return NULL;
  if (text != NULL) *text = femu_slice_from_bytes(at->text, at->text_len);
  return at->rules;
}

/* The length of the malformed part `bytes` begins with, as Rust's `Utf8Error::error_len` reports it; 0 when it
 * begins with a well-formed sequence (femu_rtdb_request.c `lossy_malformed_len`). */
static size_t malformed_len(const uint8_t *bytes, size_t len) {
  uint8_t lead = bytes[0];
  if (lead < 0x80U) return 0U;
  size_t need;
  uint8_t lo = 0x80U, hi = 0xBFU;
  if (lead >= 0xC2U && lead <= 0xDFU) {
    need = 2U;
  } else if (lead >= 0xE0U && lead <= 0xEFU) {
    need = 3U;
    if (lead == 0xE0U) lo = 0xA0U;
    if (lead == 0xEDU) hi = 0x9FU;
  } else if (lead >= 0xF0U && lead <= 0xF4U) {
    need = 4U;
    if (lead == 0xF0U) lo = 0x90U;
    if (lead == 0xF4U) hi = 0x8FU;
  } else {
    return 1U;
  }
  if (len < 2U) return 1U;
  if (bytes[1] < lo || bytes[1] > hi) return 1U;
  for (size_t i = 2U; i < need; i++) {
    if (i >= len) return i;
    if (bytes[i] < 0x80U || bytes[i] > 0xBFU) return i;
  }
  return 0U;
}

/* `String::from_utf8_lossy` of `body`, malloc'ed. */
static uint8_t *lossy(const uint8_t *body, size_t len, size_t *out_len) {
  if (len > (SIZE_MAX - 1U) / 3U) return NULL;
  uint8_t *out = (uint8_t *)malloc(len * 3U + 1U);
  if (out == NULL) return NULL;
  size_t n = 0U;
  for (size_t i = 0U; i < len;) {
    size_t bad = malformed_len(body + i, len - i);
    if (bad > 0U) {
      out[n++] = 0xEFU;
      out[n++] = 0xBFU;
      out[n++] = 0xBDU;
      i += bad;
      continue;
    }
    size_t step = femu_utf8_step(body, len, i);
    if (step == 0U) step = 1U;
    memcpy(out + n, body + i, step);
    n += step;
    i += step;
  }
  *out_len = n;
  return out;
}

femu_rtdb_rules_set_t femu_rtdb_rules_store_set(femu_rtdb_rules_store_t *store, femu_slice_t ns, const uint8_t *body,
                                                size_t len, char **detail, size_t *detail_len) {
  *detail = NULL;
  *detail_len = 0U;
  size_t text_len = 0U;
  uint8_t *text = lossy(body, len, &text_len);
  if (text == NULL) return FEMU_RTDB_RULES_SET_OOM;
  femu_rtdb_rules_t *rules = femu_rtdb_rules_load(text, text_len);
  if (rules == NULL) {
    free(text);
    return FEMU_RTDB_RULES_SET_OOM;
  }
  if (!rules->ok) {
    bool built = femu_rtdb_rules_error_detail(rules, detail, detail_len);
    femu_rtdb_rules_free(rules);
    free(text);
    return built ? FEMU_RTDB_RULES_SET_REFUSED : FEMU_RTDB_RULES_SET_OOM;
  }
  loaded_t *at = find(store, ns);
  if (at != NULL) {
    if (at->text_len == text_len && (text_len == 0U || memcmp(at->text, text, text_len) == 0)) {
      /* The same text: what is loaded stays, retrying any observation array missed under transient OOM. */
      if (!observations_complete(at->rules->root)) observations(at->rules->root, true);
      femu_rtdb_rules_free(rules);
      free(text);
      return FEMU_RTDB_RULES_SET_OK;
    }
    observations(at->rules->root, false);
    observations(rules->root, true);
    femu_rtdb_rules_free(at->rules);
    free(at->text);
    at->rules = rules;
    at->text = text;
    at->text_len = text_len;
    return FEMU_RTDB_RULES_SET_OK;
  }
  if (store->count == store->cap) {
    size_t cap = store->cap == 0U ? 4U : store->cap * 2U;
    loaded_t *grown = (loaded_t *)realloc(store->items, cap * sizeof(*grown));
    if (grown == NULL) {
      femu_rtdb_rules_free(rules);
      free(text);
      return FEMU_RTDB_RULES_SET_OOM;
    }
    store->items = grown;
    store->cap = cap;
  }
  uint8_t *name = (uint8_t *)malloc(ns.len + 1U);
  if (name == NULL) {
    femu_rtdb_rules_free(rules);
    free(text);
    return FEMU_RTDB_RULES_SET_OOM;
  }
  if (ns.len > 0U) memcpy(name, ns.ptr, ns.len);
  loaded_t *made = &store->items[store->count++];
  made->ns = name;
  made->ns_len = ns.len;
  made->text = text;
  made->text_len = text_len;
  observations(rules->root, true);
  made->rules = rules;
  return FEMU_RTDB_RULES_SET_OK;
}

/* --- `auth` --- */

static const char *const kReserved[10] = {"sub", "uid", "iat", "exp", "nbf", "aud", "iss", "jti", "auth_time", "firebase"};

bool femu_rtdb_claim_is_reserved(const uint8_t *name, size_t len) {
  for (size_t i = 0U; i < 10U; i++) {
    size_t n = strlen(kReserved[i]);
    if (n == len && memcmp(name, kReserved[i], n) == 0) return true;
  }
  return false;
}

static const femu_rtdb_json_t *string_value(femu_arena_t *arena, const char *text) {
  femu_rtdb_json_t *value = (femu_rtdb_json_t *)femu_arena_calloc(arena, 1U, sizeof(*value));
  if (value == NULL) return NULL;
  value->kind = FEMU_RTDB_JSON_STRING;
  value->text = (const uint8_t *)text;
  value->text_len = strlen(text);
  return value;
}

bool femu_rtdb_auth_from_claims(femu_slice_t claims_json, bool strict, femu_arena_t *arena,
                                const femu_rtdb_json_t **auth, bool *oom) {
  *oom = false;
  femu_rtdb_json_read_t read;
  femu_rtdb_json_read_err_t err = femu_rtdb_json_read(claims_json.ptr, claims_json.len, NULL, arena, &read);
  if (err == FEMU_RTDB_JSON_READ_OOM) *oom = true;
  if (err != FEMU_RTDB_JSON_READ_OK || read.json->kind != FEMU_RTDB_JSON_OBJECT) return false;
  const femu_rtdb_json_t *claims = read.json;
  if (!strict && !read.iat_is_number) return false;
  const femu_rtdb_json_t *sub = femu_rtdb_json_member(claims, "sub");
  if (sub == NULL || sub->kind != FEMU_RTDB_JSON_STRING) return false;
  if (strict) {
    const femu_rtdb_json_t *iat = femu_rtdb_json_member(claims, "iat");
    if (iat == NULL || iat->kind != FEMU_RTDB_JSON_NUMBER) return false;
  }
  const femu_rtdb_json_t *provider = NULL;
  const femu_rtdb_json_t *firebase = femu_rtdb_json_member(claims, "firebase");
  if (firebase != NULL && firebase->kind == FEMU_RTDB_JSON_OBJECT) provider = femu_rtdb_json_member(firebase, "sign_in_provider");
  if (provider == NULL) provider = string_value(arena, "anonymous");
  femu_rtdb_member_t *members = (femu_rtdb_member_t *)femu_arena_alloc(arena, (claims->count + 3U) * sizeof(*members));
  femu_rtdb_json_t *object = (femu_rtdb_json_t *)femu_arena_calloc(arena, 1U, sizeof(*object));
  if (provider == NULL || members == NULL || object == NULL) {
    *oom = true;
    return false;
  }
  /* In the reference's insertion order; sorting keeps the last of a repeated key, as its map does. */
  size_t n = 0U;
  members[n++] = (femu_rtdb_member_t){(const uint8_t *)"token", 5U, claims};
  members[n++] = (femu_rtdb_member_t){(const uint8_t *)"provider", 8U, provider};
  for (size_t i = 0U; i < claims->count; i++) {
    const femu_rtdb_member_t *claim = &claims->members[i];
    if (!femu_rtdb_claim_is_reserved(claim->key, claim->key_len)) members[n++] = *claim;
  }
  members[n++] = (femu_rtdb_member_t){(const uint8_t *)"uid", 3U, sub};
  object->kind = FEMU_RTDB_JSON_OBJECT;
  object->members = members;
  object->count = femu_rtdb_json_sort_members(members, n);
  *auth = object;
  return true;
}
