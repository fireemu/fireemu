/* The delivery commands of the Pub/Sub differential oracle (femu_ps_diff.h). They work on the registry of the `REG`
 * commands. Names, ids, data and keys are hex; times are nanoseconds in decimal (`<l>` logical, `<d>` delivery).
 *
 *   DLV SEED <seed>                                 the determinism seed of the broker
 *   DLV PUSHMIN <nanos>                             set_push_minimum_redelivery_interval
 *   DLV FN <subscription>                           mark_function_subscription
 *   DLV PUB <topic> <now> <messages> <ids>          publish -> OK <message ids>; <ids> is `-` for broker ids or the
 *                                                   chosen ids joined by ","
 *   DLV PUBN <topic> <now> <count> <data>           publish of <count> copies of one message -> OK <first id> <last id>
 *   DLV PULL <subscription> <max> <l> <d> <separate>
 *                                                   -> OK <received> <forwarded>; received is ";"-joined
 *                                                   <ack id>:<message id>:<attempt>:<data>:<publish nanos>, forwarded
 *                                                   is ","-joined message ids, each `-` when empty
 *   DLV ACK <subscription> <ack ids>                -> OK <how many leases ended>
 *   DLV MOD <subscription> <ack ids> <seconds> <l> <d>
 *   DLV MODS <subscription> <ack id>=<seconds>,... <l> <d>
 *   DLV KEEP <subscription> <ack ids> <l> <d>       retain_outstanding_ack_ids -> OK <ack ids>
 *   DLV EXP <subscription> <l> <d> | DLV EXPALL <l> <d> | DLV CONV <subscription> <l> <d>
 *   DLV DONE <subscription> <message id>            complete_dead_letter -> OK <0|1>
 *   DLV NEXT <subscription> <l> <d>                 -> OK <next pull deadline or -> <next delivery or -> <pending
 *                                                   transfers>
 *
 * <messages> is ";"-joined <data>|<attributes>|<ordering key>, or `-` for none; an id list is ","-joined, `-` when
 * empty, and an item of `.` is the empty id. */
#include "femu_ps_diff.h"
#include "femu_ps_diff_rules.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "femu_ps_delivery.h"
#include "femu_ps_error.h"

#define DLV_MAX_MESSAGES 64U
#define DLV_MAX_ATTRS 8U
#define DLV_MAX_IDS 64U
#define DLV_MAX_STORE 1024U

typedef struct {
  uint8_t *ptrs[DLV_MAX_STORE];
  size_t count;
} store_t;

static void store_free(store_t *s) {
  for (size_t i = 0U; i < s->count; i++) free(s->ptrs[i]);
  s->count = 0U;
}

static bool unhex(store_t *store, const char *text, femu_slice_t *out) {
  size_t len = strlen(text);
  if (len % 2U != 0U || store->count >= DLV_MAX_STORE) return false;
  uint8_t *bytes = malloc(len / 2U + 1U);
  if (bytes == NULL) return false;
  store->ptrs[store->count++] = bytes;
  if (!femu_ps_diff_unhex((const uint8_t *)text, len, false, bytes)) return false;
  *out = femu_slice_from_bytes(bytes, len / 2U);
  return true;
}

static void put_hex(FILE *out, femu_slice_t s) {
  for (size_t i = 0U; i < s.len; i++) fprintf(out, "%02x", s.ptr[i]);
}

static bool answer(FILE *out, bool ok, femu_ps_error_t *err) {
  if (ok) {
    fputs("OK\n", out);
  } else {
    fprintf(out, "ERR\t%s\t", femu_ps_code_name(err->code));
    put_hex(out, femu_slice_from_bytes((const uint8_t *)femu_ps_error_message(err), err->message_len));
    fputc('\n', out);
  }
  return true;
}

static size_t split_at(char *text, char sep, char **items, size_t max) {
  size_t n = 0U;
  char *at = text;
  while (femu_ps_diff_field_room(n, max)) {
    items[n++] = at;
    char *next = strchr(at, sep);
    if (next == NULL) break;
    *next = '\0';
    at = next + 1;
  }
  return n;
}

/* An id list: `-` is empty, `.` is the empty id. */
static bool parse_ids(store_t *store, char *field, femu_slice_t *ids, size_t *count) {
  *count = 0U;
  if (femu_ps_text_equals(FEMU_PS_DIFF_WORD(field, "-"))) return true;
  char *items[DLV_MAX_IDS];
  size_t n = split_at(field, ',', items, DLV_MAX_IDS);
  for (size_t i = 0U; i < n; i++) {
    if (!unhex(store, femu_ps_text_equals(FEMU_PS_DIFF_WORD(items[i], ".")) ? "" : items[i], &ids[i])) return false;
  }
  *count = n;
  return true;
}

static bool parse_message(store_t *store, char *field, femu_ps_message_t *message, femu_ps_attr_t *attrs) {
  char *parts[3];
  if (split_at(field, '|', parts, 3U) != 3U) return false;
  memset(message, 0, sizeof(*message));
  if (!unhex(store, parts[0], &message->data) || !unhex(store, parts[2], &message->ordering_key)) return false;
  if (femu_ps_text_equals(FEMU_PS_DIFF_WORD(parts[1], "-"))) return true;
  char *pairs[DLV_MAX_ATTRS];
  size_t n = split_at(parts[1], ',', pairs, DLV_MAX_ATTRS);
  for (size_t i = 0U; i < n; i++) {
    char *eq = strchr(pairs[i], '=');
    if (eq == NULL) return false;
    *eq = '\0';
    if (!unhex(store, pairs[i], &attrs[i].key) || !unhex(store, eq + 1, &attrs[i].value)) return false;
  }
  message->attrs = attrs;
  message->attr_count = n;
  return true;
}

static femu_ps_times_t parse_times(const char *logical, const char *delivery) {
  return femu_ps_times(strtoll(logical, NULL, 10), strtoll(delivery, NULL, 10));
}

static void put_ids(FILE *out, const femu_slice_t *ids, size_t count) {
  if (count == 0U) fputc('-', out);
  for (size_t i = 0U; i < count; i++) {
    if (i > 0U) fputc(',', out);
    put_hex(out, ids[i]);
  }
}

static bool handle_publish(FILE *out, femu_ps_registry_t *reg, store_t *store, char **f, size_t nf,
                           femu_ps_error_t *err) {
  femu_slice_t topic;
  if (nf != 6U || !unhex(store, f[2], &topic)) return false;
  int64_t now = strtoll(f[3], NULL, 10);
  femu_ps_published_t published;
  femu_ps_published_init(&published);
  bool ok;
  if (femu_ps_text_equals(FEMU_PS_DIFF_WORD(f[1], "PUBN"))) {
    size_t count = (size_t)strtoull(f[4], NULL, 10);
    femu_slice_t data;
    if (!unhex(store, f[5], &data)) return false;
    femu_ps_message_t *messages = calloc(count == 0U ? 1U : count, sizeof(*messages));
    if (messages == NULL) return false;
    for (size_t i = 0U; i < count; i++) messages[i].data = data;
    ok = femu_ps_publish(reg, topic, messages, count, now, &published, err);
    free(messages);
    if (!ok) return answer(out, false, err);
    fputs("OK\t", out);
    if (published.count > 0U) {
      put_hex(out, published.messages[0]->message_id);
      fputc('\t', out);
      put_hex(out, published.messages[published.count - 1U]->message_id);
    }
    fputc('\n', out);
    femu_ps_published_free(&published);
    return true;
  }
  static femu_ps_message_t messages[DLV_MAX_MESSAGES];
  static femu_ps_attr_t attrs[DLV_MAX_MESSAGES][DLV_MAX_ATTRS];
  size_t count = 0U;
  if (!femu_ps_text_equals(FEMU_PS_DIFF_WORD(f[4], "-"))) {
    char *items[DLV_MAX_MESSAGES];
    count = split_at(f[4], ';', items, DLV_MAX_MESSAGES);
    for (size_t i = 0U; i < count; i++) {
      if (!parse_message(store, items[i], &messages[i], attrs[i])) return false;
    }
  }
  if (femu_ps_text_equals(FEMU_PS_DIFF_WORD(f[5], "-"))) {
    ok = femu_ps_publish(reg, topic, messages, count, now, &published, err);
  } else {
    femu_slice_t ids[DLV_MAX_IDS];
    size_t id_count = 0U;
    if (!parse_ids(store, f[5], ids, &id_count) || id_count != count) return false;
    ok = femu_ps_publish_with_message_ids(reg, topic, messages, ids, count, now, &published, err);
  }
  if (!ok) return answer(out, false, err);
  fputs("OK\t", out);
  if (published.count == 0U) fputc('-', out);
  for (size_t i = 0U; i < published.count; i++) {
    if (i > 0U) fputc(',', out);
    put_hex(out, published.messages[i]->message_id);
  }
  fputc('\n', out);
  femu_ps_published_free(&published);
  return true;
}

static bool handle_pull(FILE *out, femu_ps_registry_t *reg, femu_slice_t sub, char **f, femu_ps_error_t *err) {
  femu_ps_pull_request_t request;
  memset(&request, 0, sizeof(request));
  request.max = (size_t)strtoull(f[3], NULL, 10);
  request.separate_unkeyed = femu_ps_text_equals(FEMU_PS_DIFF_WORD(f[6], "1"));
  femu_ps_pull_result_t result;
  femu_ps_pull_result_init(&result);
  if (!femu_ps_pull(reg, sub, &request, parse_times(f[4], f[5]), &result, err)) return answer(out, false, err);
  fputs("OK\t", out);
  if (result.received_count == 0U) fputc('-', out);
  for (size_t i = 0U; i < result.received_count; i++) {
    const femu_ps_received_t *r = &result.received[i];
    if (i > 0U) fputc(';', out);
    put_hex(out, femu_slice_from_bytes((const uint8_t *)r->ack_id, r->ack_id_len));
    fputc(':', out);
    put_hex(out, r->message->message_id);
    fprintf(out, ":%u:", (unsigned)r->delivery_attempt);
    put_hex(out, r->message->message.data);
    fprintf(out, ":%lld", (long long)r->message->publish_nanos);
  }
  fputc('\t', out);
  if (result.dead_letter_count == 0U) fputc('-', out);
  for (size_t i = 0U; i < result.dead_letter_count; i++) {
    if (i > 0U) fputc(',', out);
    put_hex(out, result.dead_lettered[i]->message_id);
  }
  fputc('\n', out);
  femu_ps_pull_result_free(&result);
  return true;
}

static bool handle_next(FILE *out, femu_ps_registry_t *reg, femu_slice_t sub, char **f, femu_ps_error_t *err) {
  femu_ps_snapshot_source_t source;
  femu_ps_sub_ref_t ref;
  if (!femu_ps_snapshot_source(reg, sub, &source, err)) return answer(out, false, err);
  if (!femu_ps_registry_sub_ref(reg, sub, &ref)) return false;
  femu_ps_times_t times = parse_times(f[3], f[4]);
  int64_t at = 0;
  fputs("OK\t", out);
  if (femu_ps_sub_next_pull_deadline(ref.state, ref.config, times, &at)) {
    fprintf(out, "%lld\t", (long long)at);
  } else {
    fputs("-\t", out);
  }
  if (femu_ps_sub_next_available_at(ref.state, ref.config, &at)) {
    fprintf(out, "%lld", (long long)at);
  } else {
    fputc('-', out);
  }
  fprintf(out, "\t%zu\n", (size_t)femu_ps_diff_pending(ref.config->has_dead_letter_policy,
                                                       ref.config->has_dead_letter_policy
                                                           ? femu_ps_sub_pending_forward_count(ref.state) : 0U));
  return true;
}

static bool handle_subscription(FILE *out, femu_ps_registry_t *reg, store_t *store, char **f, size_t nf,
                                femu_ps_error_t *err) {
  const char *op = f[1];
  femu_slice_t sub;
  femu_slice_t ids[DLV_MAX_IDS];
  size_t count = 0U;
  if (nf < 3U || !unhex(store, f[2], &sub)) return false;
  if (femu_ps_diff_route(femu_ps_text_equals(FEMU_PS_DIFF_WORD(op, "FN")), nf, 3U)) {
    return answer(out, femu_ps_registry_mark_function_subscription(reg, sub, err), err);
  }
  if (femu_ps_diff_route(femu_ps_text_equals(FEMU_PS_DIFF_WORD(op, "PULL")), nf, 7U)) return handle_pull(out, reg, sub, f, err);
  if (femu_ps_diff_route(femu_ps_text_equals(FEMU_PS_DIFF_WORD(op, "NEXT")), nf, 5U)) return handle_next(out, reg, sub, f, err);
  if (femu_ps_diff_route(femu_ps_text_equals(FEMU_PS_DIFF_WORD(op, "ACK")), nf, 4U)) {
    size_t acked = 0U;
    if (!parse_ids(store, f[3], ids, &count)) return false;
    if (!femu_ps_acknowledge(reg, sub, ids, count, &acked, err)) return answer(out, false, err);
    fprintf(out, "OK\t%zu\n", acked);
    return true;
  }
  if (femu_ps_diff_route(femu_ps_text_equals(FEMU_PS_DIFF_WORD(op, "MOD")), nf, 7U)) {
    if (!parse_ids(store, f[3], ids, &count)) return false;
    uint32_t seconds = (uint32_t)strtoul(f[4], NULL, 10);
    return answer(out, femu_ps_modify_ack_deadline(reg, sub, ids, count, seconds, parse_times(f[5], f[6]), err), err);
  }
  if (femu_ps_diff_route(femu_ps_text_equals(FEMU_PS_DIFF_WORD(op, "MODS")), nf, 6U)) {
    uint32_t seconds[DLV_MAX_IDS];
    if (!femu_ps_text_equals(FEMU_PS_DIFF_WORD(f[3], "-"))) {
      char *items[DLV_MAX_IDS];
      count = split_at(f[3], ',', items, DLV_MAX_IDS);
      for (size_t i = 0U; i < count; i++) {
        char *eq = strchr(items[i], '=');
        if (eq == NULL) return false;
        *eq = '\0';
        if (!unhex(store, items[i], &ids[i])) return false;
        seconds[i] = (uint32_t)strtoul(eq + 1, NULL, 10);
      }
    }
    return answer(out, femu_ps_modify_ack_deadlines(reg, sub, ids, seconds, count, parse_times(f[4], f[5]), err), err);
  }
  if (femu_ps_diff_route(femu_ps_text_equals(FEMU_PS_DIFF_WORD(op, "KEEP")), nf, 6U)) {
    if (!parse_ids(store, f[3], ids, &count)) return false;
    if (!femu_ps_retain_outstanding_ack_ids(reg, sub, ids, &count, parse_times(f[4], f[5]), err)) {
      return answer(out, false, err);
    }
    fputs("OK\t", out);
    put_ids(out, ids, count);
    fputc('\n', out);
    return true;
  }
  if (femu_ps_diff_route(femu_ps_text_equals(FEMU_PS_DIFF_WORD(op, "EXP")), nf, 5U)) {
    return answer(out, femu_ps_expire_lapsed(reg, sub, parse_times(f[3], f[4]), err), err);
  }
  if (femu_ps_diff_route(femu_ps_text_equals(FEMU_PS_DIFF_WORD(op, "CONV")), nf, 5U)) {
    return answer(out, femu_ps_convert_to_lease_clock(reg, sub, parse_times(f[3], f[4]), err), err);
  }
  if (femu_ps_diff_route(femu_ps_text_equals(FEMU_PS_DIFF_WORD(op, "DONE")), nf, 4U)) {
    femu_slice_t message_id;
    bool completed = false;
    if (!unhex(store, f[3], &message_id)) return false;
    if (!femu_ps_complete_dead_letter(reg, sub, message_id, &completed, err)) return answer(out, false, err);
    fprintf(out, "OK\t%d\n", completed ? 1 : 0);
    return true;
  }
  return false;
}

bool femu_ps_delivery_diff_handle(FILE *out, char **f, size_t nf) {
  femu_ps_registry_t *reg = femu_ps_registry_diff_registry();
  if (nf < 2U || !femu_ps_text_equals(FEMU_PS_DIFF_WORD(f[0], "DLV")) || reg == NULL) return false;
  const char *op = f[1];
  if (femu_ps_diff_route(femu_ps_text_equals(FEMU_PS_DIFF_WORD(op, "SEED")), nf, 3U)) {
    femu_ps_set_seed(reg, strtoull(f[2], NULL, 10));
    fputs("OK\n", out);
    return true;
  }
  if (femu_ps_diff_route(femu_ps_text_equals(FEMU_PS_DIFF_WORD(op, "PUSHMIN")), nf, 3U)) {
    femu_ps_set_push_minimum_redelivery_interval(reg, strtoll(f[2], NULL, 10));
    fputs("OK\n", out);
    return true;
  }
  if (femu_ps_diff_route(femu_ps_text_equals(FEMU_PS_DIFF_WORD(op, "EXPALL")), nf, 4U)) {
    femu_ps_expire_all(reg, parse_times(f[2], f[3]));
    fputs("OK\n", out);
    return true;
  }
  store_t store;
  store.count = 0U;
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  bool understood;
  if (femu_ps_text_equals(FEMU_PS_DIFF_WORD(op, "PUB")) || femu_ps_text_equals(FEMU_PS_DIFF_WORD(op, "PUBN"))) {
    understood = handle_publish(out, reg, &store, f, nf, &err);
  } else {
    understood = handle_subscription(out, reg, &store, f, nf, &err);
  }
  femu_ps_error_reset(&err);
  store_free(&store);
  return understood;
}
