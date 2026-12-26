/* The rules loaded for each namespace, and `auth` (access.rs). See femu_rtdb_rules_store.h. */

/* First, before any header that defines another `_include_pulse` spec module: PAL opens every spec module defined
 * earlier in a translation unit inside the later ones, and this module must read the same here as in its own header's
 * kernel. */
#include "femu_rtdb_request_scan.h"

#include "femu_rtdb_rules_store.h"

#include "femu_rtdb_coverage.h"
#include "femu_rtdb_bytes.h"
#include "femu_rtdb_rules_state_scan.h"
#include <stdlib.h>
#include <string.h>

typedef femu_rtdb_binding_t loaded_t;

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
    uint8_t action = femu_rtdb_rules_observation_action(enable, rule->observations != NULL, rule->node_count);
    if (action == FEMU_RTDB_OBSERVATIONS_ALLOCATE) {
      rule->observations = calloc(rule->node_count, sizeof(observation_t));
    } else if (action == FEMU_RTDB_OBSERVATIONS_FREE) {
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
    if (rules[i] != NULL && femu_rtdb_rules_observation_action(true, rules[i]->observations != NULL, rules[i]->node_count) == FEMU_RTDB_OBSERVATIONS_ALLOCATE) return false;
  }
  for (size_t i = 0; i < level->child_count; i++) {
    if (!observations_complete(level->children[i].level)) return false;
  }
  return true;
}

void femu_rtdb_rules_store_destroy(femu_rtdb_rules_store_t *store) {
  if (store == NULL) return;
  while (store->count) {
    loaded_t *last = &store->items[store->count - 1U];
    femu_rtdb_rules_store_remove(store, femu_slice_from_bytes(last->ns, last->ns_len));
  }
  free(store->items);
  free(store);
}

static loaded_t *find(const femu_rtdb_rules_store_t *store, femu_slice_t ns) {
  for (size_t i = 0U; i < store->count; i++) {
    loaded_t *at = &store->items[i];
    if (ns.len == 0U ? at->ns_len == 0U : femu_rtdb_bytes_is(at->ns, at->ns_len, ns.ptr, ns.len)) return at;
  }
  return NULL;
}

const femu_rtdb_rules_t *femu_rtdb_rules_store_get(const femu_rtdb_rules_store_t *store, femu_slice_t ns,
                                                   femu_slice_t *text) {
  const loaded_t *at = store != NULL ? find(store, ns) : NULL;
  if (!at && store && store->fallback) at = find(store->fallback, ns);
  if (at == NULL) return NULL;
  if (text != NULL) *text = femu_slice_from_bytes(at->text, at->text_len);
  return at->rules;
}

size_t femu_rtdb_rules_store_count(const femu_rtdb_rules_store_t *store) { return store->count; }

femu_slice_t femu_rtdb_rules_store_at(const femu_rtdb_rules_store_t *store, size_t index, femu_slice_t *text) {
  const loaded_t *item = &store->items[index];
  *text = femu_slice_from_bytes(item->text, item->text_len);
  return femu_slice_from_bytes(item->ns, item->ns_len);
}

void femu_rtdb_rules_store_remove(femu_rtdb_rules_store_t *store, femu_slice_t ns) {
  /* Destruction passes the last entry's own name. Avoid a full search for each release. */
  loaded_t *last = store && store->count ? &store->items[store->count - 1U] : NULL;
  loaded_t *at = last && last->ns == ns.ptr && last->ns_len == ns.len ? last : (store ? find(store, ns) : NULL);
  if (at == NULL) return;
  size_t index = (size_t)(at - store->items);
  if (femu_rtdb_rules_release(at->owners)) {
    free(at->owners);
    free(at->ns);
    free(at->text);
    observations(at->rules->root, false);
    femu_rtdb_rules_free(at->rules);
  }
  if (index + 1U < store->count) {
    memmove(&store->items[index], &store->items[index + 1U], (store->count - index - 1U) * sizeof(*store->items));
  }
  store->count--;
}


/* `String::from_utf8_lossy` as functions for the contracts below. `error_len s i` is Rust's `Utf8Error::error_len` of
 * the bytes from `i` (femu_rtdb_utf8_error_len); each step takes the malformed part, replaced by U+FFFD (EF BF BD), or
 * one well-formed sequence, copied. */
_include_pulse(RtdbRulesStoreLossy,
  module S = FStar.Seq
  let b (s: S.seq FStar.UInt8.t) (j: int) : int = if 0 <= j && j < S.length s then FStar.UInt8.v (S.index s j) else 0
  let lo (a: int) : int = if a = 224 then 160 else if a = 240 then 144 else 128
  let hi (a: int) : int = if a = 237 then 159 else if a = 244 then 143 else 191
  let need (a: int) : nat = if 194 <= a && a <= 223 then 2 else if 224 <= a && a <= 239 then 3 else 4
  let cont (x: int) = 128 <= x && x <= 191
  let error_len (s: S.seq FStar.UInt8.t) (i: nat) : nat =
    let a = b s i in
    if a < 128 then 0
    else if a < 194 || a > 244 || i + 2 > S.length s || b s (i + 1) < lo a || b s (i + 1) > hi a then 1
    else if need a = 2 then 0
    else if i + 3 > S.length s || not (cont (b s (i + 2))) then 2
    else if need a = 3 then 0
    else if i + 4 > S.length s || not (cont (b s (i + 3))) then 3
    else 0
  let width (s: S.seq FStar.UInt8.t) (i: nat) : (w: nat { w >= 1 }) =
    if error_len s i > 0 then error_len s i else if b s i < 128 then 1 else need (b s i)
  let fffd : S.seq FStar.UInt8.t = S.upd (S.upd (S.create 3 239uy) 1 191uy) 2 189uy
  let piece (s: S.seq FStar.UInt8.t) (i: nat) : S.seq FStar.UInt8.t =
    if error_len s i > 0 then fffd else if i + width s i <= S.length s then S.slice s i (i + width s i) else S.empty
  let rec lossy (s: S.seq FStar.UInt8.t) (i: nat) : Tot (S.seq FStar.UInt8.t) (decreases (if i < S.length s then S.length s - i else 0)) =
    if i >= S.length s then S.empty else S.append (piece s i) (lossy s (i + width s i))
  let unfold_step (s: S.seq FStar.UInt8.t) (i: nat)
    : Lemma (requires i < S.length s) (ensures lossy s i == S.append (piece s i) (lossy s (i + width s i))) = ()
  let piece_fffd (s: S.seq FStar.UInt8.t) (i: nat)
    : Lemma (requires error_len s i > 0) (ensures piece s i == fffd /\ S.length fffd == 3) = ()
  let fffd_bytes (j: int) : Lemma (b fffd j == (if j = 0 then 239 else if j = 1 then 191 else if j = 2 then 189 else 0)) =
    S.lemma_index_create 3 239uy 0; S.lemma_index_create 3 239uy 1; S.lemma_index_create 3 239uy 2;
    S.lemma_index_upd1 (S.create 3 239uy) 1 191uy; S.lemma_index_upd2 (S.create 3 239uy) 1 191uy 0; S.lemma_index_upd2 (S.create 3 239uy) 1 191uy 2;
    S.lemma_index_upd1 (S.upd (S.create 3 239uy) 1 191uy) 2 189uy;
    S.lemma_index_upd2 (S.upd (S.create 3 239uy) 1 191uy) 2 189uy 0; S.lemma_index_upd2 (S.upd (S.create 3 239uy) 1 191uy) 2 189uy 1
  let piece_copy (s: S.seq FStar.UInt8.t) (i: nat)
    : Lemma (requires i < S.length s /\ error_len s i == 0)
            (ensures i + width s i <= S.length s /\ S.length (piece s i) == width s i
                     /\ (forall (j: nat). j < width s i ==> b (piece s i) j == b s (i + j))) = ()
  let whole (s: S.seq FStar.UInt8.t) : S.seq FStar.UInt8.t = lossy s 0
  let byte_at (s: S.seq FStar.UInt8.t) (k: int) : int = if 0 <= k && k < S.length (whole s) then FStar.UInt8.v (S.index (whole s) k) else 256
  let suffix_at (s: S.seq FStar.UInt8.t) (n i: nat) : prop = n <= S.length (whole s) /\ S.slice (whole s) n (S.length (whole s)) == lossy s i
  let start (s: S.seq FStar.UInt8.t) : Lemma (suffix_at s 0 0) = S.lemma_eq_intro (S.slice (whole s) 0 (S.length (whole s))) (whole s)
  let index_after (t p r: S.seq FStar.UInt8.t) (n: nat) (j: nat)
    : Lemma (requires n <= S.length t /\ S.slice t n (S.length t) == S.append p r /\ j < S.length p)
            (ensures n + j < S.length t /\ b t (n + j) == b p j) =
    S.lemma_len_append p r;
    S.lemma_index_slice t n (S.length t) j;
    S.lemma_index_app1 p r j
  let tail_after (t p r: S.seq FStar.UInt8.t) (n: nat)
    : Lemma (requires n <= S.length t /\ S.slice t n (S.length t) == S.append p r)
            (ensures n + S.length p <= S.length t /\ S.slice t (n + S.length p) (S.length t) == r) =
    S.lemma_len_append p r;
    let aux (k: nat { k < S.length r }) : Lemma (S.index (S.slice t (n + S.length p) (S.length t)) k == S.index r k) =
      S.lemma_index_slice t n (S.length t) (S.length p + k);
      S.lemma_index_app2 p r (S.length p + k) in
    FStar.Classical.forall_intro aux;
    S.lemma_eq_intro (S.slice t (n + S.length p) (S.length t)) r
  let advance (s: S.seq FStar.UInt8.t) (n i: nat)
    : Lemma (requires i < S.length s /\ suffix_at s n i)
            (ensures suffix_at s (n + S.length (piece s i)) (i + width s i)
                     /\ (forall (k: int). {:pattern (byte_at s k)} (n <= k /\ k < n + S.length (piece s i)) ==> byte_at s k == b (piece s i) (k - n))) =
    unfold_step s i;
    tail_after (whole s) (piece s i) (lossy s (i + width s i)) n;
    FStar.Classical.forall_intro (FStar.Classical.move_requires (index_after (whole s) (piece s i) (lossy s (i + width s i)) n))
  (* The step at `i` for the code: where the conversion goes on, and its bytes at `n..`, written in the terms the code
     knows (the replacement character, or the input from `i`). *)
  let step_fffd (s: S.seq FStar.UInt8.t) (n i: nat)
    : Lemma (requires i < S.length s /\ suffix_at s n i /\ error_len s i > 0)
            (ensures suffix_at s (n + 3) (i + error_len s i)
                     /\ (forall (k: int). {:pattern (byte_at s k)} (n <= k /\ k < n + 3) ==> byte_at s k == b fffd (k - n))) =
    advance s n i; piece_fffd s i
  let step_copy (s: S.seq FStar.UInt8.t) (n i: nat)
    : Lemma (requires i < S.length s /\ suffix_at s n i /\ error_len s i == 0)
            (ensures width s i == (if FStar.UInt8.v (S.index s i) < 128 then 1 else if FStar.UInt8.v (S.index s i) <= 223 then 2
                                   else if FStar.UInt8.v (S.index s i) <= 239 then 3 else 4)
                     /\ i + width s i <= S.length s
                     /\ suffix_at s (n + width s i) (i + width s i)
                     /\ (forall (k: int). {:pattern (byte_at s k)} (n <= k /\ k < n + width s i) ==> byte_at s k == b s (i + (k - n)))) =
    advance s n i; piece_copy s i
  let finish (s: S.seq FStar.UInt8.t) (n i: nat) : Lemma (requires i >= S.length s /\ suffix_at s n i) (ensures n == S.length (whole s)) = ()
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* Byte `k` of the conversion of the whole of `body` (256 past its end), and whether the conversion of `body` from
 * `i` is what follows its first `n` bytes. */
#define FEMU_RTDB_LOSSY_AT(k) ((_specint)_inline_pulse(RtdbRulesStoreLossy.byte_at (reveal val_body) $(k)))
#define FEMU_RTDB_LOSSY_SUFFIX(n, i)                                                                              \
  ((_Bool)_inline_pulse(RtdbRulesStoreLossy.suffix_at (reveal val_body) (SizeT.v $(n)) (SizeT.v $(i))))

/* U+FFFD (EF BF BD, the bytes of RtdbRulesStoreLossy.fffd) at `out[at]`; returns the position after it. Nothing else
 * of `out` changes. */
static size_t lossy_put_fffd(_array uint8_t *out, size_t at)
  _requires((_specint)at + 3 <= out._length)
  _ensures(out._length == _old(out._length) && (_specint)return == (_specint)at + 3)
  _ensures(out[at] == 239 && out[at + 1] == 191 && out[at + 2] == 189)
  _ensures(_forall(_specint k, (k >= at && k < (_specint)at + 3) ==>
                                   (_specint)out[k] == (_specint)_inline_pulse(RtdbRulesStoreLossy.b RtdbRulesStoreLossy.fffd ($(k) - SizeT.v $(at)))))
  _ensures(_forall(_specint j, (j >= 0 && j < out._length && (j < at || j >= (_specint)at + 3)) ==> out[j] == _old(out[j])))
{
  out[at] = 0xEFU;
  out[at + 1U] = 0xBFU;
  out[at + 2U] = 0xBDU;
  _ghost_stmt(FStar.Classical.forall_intro RtdbRulesStoreLossy.fffd_bytes);
  return at + 3U;
}

/* The `width` bytes at `body[i]` copied to `out[at]`; returns the position after them. Nothing else of `out` changes. */
static size_t lossy_copy(_array const uint8_t *body, size_t i, size_t width, _array uint8_t *out, size_t cap, size_t at)
  _requires((_specint)i + width <= body._length && out._length == cap && (_specint)at + width <= cap)
  _ensures(out._length == _old(out._length) && (_specint)return == (_specint)at + width)
  _ensures(_forall(_specint k, (k >= at && k < (_specint)at + (_specint)width) ==> out[k] == body[(_specint)i + (k - (_specint)at)]))
  _ensures(_forall(_specint j, (j >= 0 && j < out._length && (j < at || j >= (_specint)at + (_specint)width)) ==> out[j] == _old(out[j])))
{
  (void)cap; /* the contracts read it: the bound that keeps `o + 1` within size_t */
  size_t o = at;
  while (o - at < width)
    _invariant(at <= o && (_specint)o <= (_specint)at + width)
    _invariant((_specint)i + width <= body._length && (_specint)at + width <= cap && out._length == cap)
    _invariant(_forall(_specint j, (j >= 0 && j < out._length && (j < at || j >= o)) ==> out[j] == _old(out[j])))
    _invariant(_forall(_specint q, (q >= at && q < o) ==> out[q] == body[(_specint)i + (q - (_specint)at)]))
  {
    out[o] = body[i + (o - at)];
    o = o + 1U;
  }
  return o;
}

/* The length of the UTF-8 sequence the byte `lead` begins, for a sequence known to be well-formed. */
static size_t lossy_width(uint8_t lead)
  _ensures(return == (lead < 128 ? 1 : (lead <= 223 ? 2 : (lead <= 239 ? 3 : 4))))
{
  if (lead < 0x80U) return 1U;
  if (lead <= 0xDFU) return 2U;
  if (lead <= 0xEFU) return 3U;
  return 4U;
}

/* `Utf8Error::error_len` of the bytes from `body[i]` (femu_rtdb_utf8_error_len), in the terms of the spec above. */
static size_t lossy_bad(_array const uint8_t *body, size_t len, size_t i)
  _requires(body._length == len && i < len)
  _ensures((_specint)return == (_specint)_inline_pulse(RtdbRulesStoreLossy.error_len (reveal val_body) (SizeT.v $(i))))
{
  return femu_rtdb_utf8_error_len(body + i, len - i);
}

/* One step of the conversion at `body[i]`: the replacement character for a malformed part, or the well-formed
 * sequence there, written at `out[*n]`. Returns how many bytes of `body` it took; `*n` moves past what it wrote, and
 * `out[0..*n)` stays the start of the conversion. */
static size_t lossy_step(_array const uint8_t *body, size_t len, size_t i, _array uint8_t *out, size_t cap, size_t *n)
  _requires(body._length == len && i < len && out._length == cap && (_specint)*n + 4 <= cap)
  _requires(FEMU_RTDB_LOSSY_SUFFIX(*n, i))
  _requires(_forall(_specint k, (k >= 0 && k < *n) ==> (_specint)out[k] == FEMU_RTDB_LOSSY_AT(k)))
  _ensures(out._length == cap)
  _ensures(return >= 1 && (_specint)i + return <= len && *n >= _old(*n) && (_specint)*n <= (_specint)_old(*n) + 3 * (_specint)return)
  _ensures(FEMU_RTDB_LOSSY_SUFFIX(*n, i + return))
  _ensures(_forall(_specint k, (k >= 0 && k < *n) ==> (_specint)out[k] == FEMU_RTDB_LOSSY_AT(k)))
{
  size_t at = *n;
  size_t bad = lossy_bad(body, len, i);
  if (bad > 0U) {
    _ghost_stmt(RtdbRulesStoreLossy.step_fffd (reveal val_body) (SizeT.v $(at)) (SizeT.v $(i)));
    *n = lossy_put_fffd(out, at);
    return bad;
  }
  _ghost_stmt(RtdbRulesStoreLossy.step_copy (reveal val_body) (SizeT.v $(at)) (SizeT.v $(i)));
  size_t width = lossy_width(body[i]);
  *n = lossy_copy(body, i, width, out, cap, at);
  return width;
}

/* `String::from_utf8_lossy` of `body` into `out` (room for three bytes per input byte and one more): `out[0..return)`
 * is the conversion, all of it. */
static size_t lossy_fill(_array const uint8_t *body, size_t len, _array uint8_t *out, size_t cap)
  _requires(body._length == len && out._length == cap && (_specint)cap == 3 * (_specint)len + 1)
  _ensures(out._length == _old(out._length) && (_specint)return <= 3 * (_specint)len)
  _ensures((_specint)return == (_specint)_inline_pulse(Seq.length (RtdbRulesStoreLossy.whole (reveal val_body))))
  _ensures(_forall(_specint k, (k >= 0 && k < return) ==> (_specint)out[k] == FEMU_RTDB_LOSSY_AT(k)))
{
  size_t n = 0U;
  size_t i = 0U;
  _ghost_stmt(RtdbRulesStoreLossy.start (reveal val_body));
  while (i < len)
    _invariant(i <= len && body._length == len && out._length == cap && (_specint)cap == 3 * (_specint)len + 1 && (_specint)n <= 3 * (_specint)i)
    _invariant(FEMU_RTDB_LOSSY_SUFFIX(n, i))
    _invariant(_forall(_specint k, (k >= 0 && k < n) ==> (_specint)out[k] == FEMU_RTDB_LOSSY_AT(k)))
  {
    size_t step = lossy_step(body, len, i, out, cap, &n);
    i = i + step;
  }
  _ghost_stmt(RtdbRulesStoreLossy.finish (reveal val_body) (SizeT.v $(n)) (SizeT.v $(i)));
  return n;
}

/* `String::from_utf8_lossy` of `body`, malloc'ed. */
static uint8_t *lossy(const uint8_t *body, size_t len, size_t *out_len) {
  size_t cap = femu_rtdb_rules_lossy_cap(len, SIZE_MAX);
  if (cap == 0U) return NULL;
  uint8_t *out = (uint8_t *)malloc(cap);
  if (out == NULL) return NULL;
  *out_len = lossy_fill(body, len, out, cap);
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
      at->inherited = false;
      if (!observations_complete(at->rules->root)) observations(at->rules->root, true);
      femu_rtdb_rules_free(rules);
      free(text);
      return FEMU_RTDB_RULES_SET_OK;
    }
  }
  if (!at && store->count == store->cap) {
    size_t cap = femu_rtdb_rules_grow(store->cap, 4U, SIZE_MAX / sizeof(loaded_t));
    loaded_t *grown = cap == 0U ? NULL : (loaded_t *)realloc(store->items, cap * sizeof(*grown));
    if (grown == NULL) {
      femu_rtdb_rules_free(rules);
      free(text);
      return FEMU_RTDB_RULES_SET_OOM;
    }
    store->items = grown;
    store->cap = cap;
  }
  size_t name_bytes = femu_rtdb_rules_terminated(0U, ns.len, SIZE_MAX);
  uint8_t *name = name_bytes == 0U ? NULL : (uint8_t *)malloc(name_bytes);
  size_t *owners = malloc(sizeof(*owners));
  if (!name || !owners) {
    free(name);
    free(owners);
    femu_rtdb_rules_free(rules);
    free(text);
    return FEMU_RTDB_RULES_SET_OOM;
  }
  if (ns.len > 0U) memcpy(name, ns.ptr, ns.len);
  if (at) femu_rtdb_rules_store_remove(store, ns);
  loaded_t *made = &store->items[store->count++];
  *owners = 1U;
  made->inherited = false;
  made->owners = owners;
  made->ns = name;
  made->ns_len = ns.len;
  made->text = text;
  made->text_len = text_len;
  observations(rules->root, true);
  made->rules = rules;
  return FEMU_RTDB_RULES_SET_OK;
}

/* --- `auth` --- */

bool femu_rtdb_claim_is_reserved(_array const uint8_t *name, size_t len) {
  if (len == 3U) {
    uint8_t a = name[0], b = name[1], c = name[2];
    return (a == 115U && b == 117U && c == 98U) ||  /* sub */
           (a == 117U && b == 105U && c == 100U) || /* uid */
           (a == 105U && b == 97U && c == 116U) ||  /* iat */
           (a == 101U && b == 120U && c == 112U) || /* exp */
           (a == 110U && b == 98U && c == 102U) ||  /* nbf */
           (a == 97U && b == 117U && c == 100U) ||  /* aud */
           (a == 105U && b == 115U && c == 115U) || /* iss */
           (a == 106U && b == 116U && c == 105U);   /* jti */
  }
  if (len == 9U) {
    return name[0] == 97U && name[1] == 117U && name[2] == 116U && name[3] == 104U && name[4] == 95U &&
           name[5] == 116U && name[6] == 105U && name[7] == 109U && name[8] == 101U; /* auth_time */
  }
  if (len == 8U) {
    return name[0] == 102U && name[1] == 105U && name[2] == 114U && name[3] == 101U && name[4] == 98U &&
           name[5] == 97U && name[6] == 115U && name[7] == 101U; /* firebase */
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
                                const femu_rtdb_json_t **auth, bool *oom, const femu_rtdb_json_t **raw) {
  *oom = false;
  femu_rtdb_json_read_t read;
  femu_rtdb_json_read_err_t err = femu_rtdb_json_read(claims_json.ptr, claims_json.len, NULL, arena, &read);
  if (err == FEMU_RTDB_JSON_READ_OOM) *oom = true;
  if (err != FEMU_RTDB_JSON_READ_OK || read.json->kind != FEMU_RTDB_JSON_OBJECT) return false;
  const femu_rtdb_json_t *claims = read.json;
  const femu_rtdb_json_t *sub = femu_rtdb_json_member(claims, "sub");
  const femu_rtdb_json_t *iat = strict ? femu_rtdb_json_member(claims, "iat") : NULL;
  if (!femu_rtdb_rules_valid_claims(strict, sub != NULL && sub->kind == FEMU_RTDB_JSON_STRING,
                                    read.iat_is_number, iat != NULL && iat->kind == FEMU_RTDB_JSON_NUMBER)) return false;
  const femu_rtdb_json_t *provider = NULL;
  const femu_rtdb_json_t *firebase = femu_rtdb_json_member(claims, "firebase");
  if (firebase != NULL && firebase->kind == FEMU_RTDB_JSON_OBJECT) provider = femu_rtdb_json_member(firebase, "sign_in_provider");
  if (provider == NULL) provider = string_value(arena, "anonymous");
  size_t slots = femu_rtdb_rules_plus_three(claims->count, SIZE_MAX / sizeof(femu_rtdb_member_t));
  femu_rtdb_member_t *members = slots == 0U ? NULL : (femu_rtdb_member_t *)femu_arena_alloc(arena, slots * sizeof(*members));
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
  if (raw) *raw = claims;
  *auth = object;
  return true;
}
