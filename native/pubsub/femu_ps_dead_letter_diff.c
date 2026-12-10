/* The dead-letter commands of the Pub/Sub differential oracle (femu_ps_diff.h). They work on the registry of the `REG`
 * commands. Names, ids, data and numbers are hex; times are nanoseconds in decimal (`<l>` logical, `<d>` delivery).
 *
 *   DLT CLEAR                                       forget the transfers earlier pulls handed out
 *   DLT IAM <0|1>                                   set_dead_letter_iam_enforcement
 *   DLT GRANTS <0|1>                                set_dead_letter_grants_required
 *   DLT NUM <project>=<number>,... | DLT NUM -      set_project_numbers
 *   DLT AUTH <subscription> <topic>                 dead_letter_authorized -> OK <0|1>
 *   DLT PULL <subscription> <max> <l> <d> <separate>
 *                                                   pull, then every reserved transfer committed at <l> -> OK
 *                                                   <received> <reserved> <forwarded>; received is ";"-joined
 *                                                   <ack id>:<message id>:<attempt>:<data>:<publish nanos>:<attrs>,
 *                                                   reserved is ","-joined message ids (`-` when empty); each reserved
 *                                                   transfer is remembered, numbered from 0 since `DLT CLEAR`
 *   DLT PEND                                        -> OK <has pending> <source>:<topic>:<message id>,... or -
 *   DLT RETRY <now>                                 retry_pending_dead_letters -> OK <forwarded>
 *   DLT HELD <k> <now>                              commit_dead_letter of the k-th remembered transfer
 *   DLT RES <k> <l> <d>                             -> OK <can commit>, then resume_dead_letter of it
 *
 * <attrs> is ","-joined <key>=<value> in key byte order, or `-`. */
#include "femu_ps_diff.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "femu_ps_dead_letter.h"
#include "femu_ps_delivery.h"
#include "femu_ps_error.h"
#include "femu_ps_registry.h"

#define DLT_MAX_NUMBERS 8U
#define DLT_MAX_NAME 256U

/* A transfer an earlier pull handed out: the names are copies, the message a counted reference. */
typedef struct {
  uint8_t source[DLT_MAX_NAME];
  size_t source_len;
  uint8_t topic[DLT_MAX_NAME];
  size_t topic_len;
  femu_ps_stored_t *message;
} held_t;

static held_t *g_held;
static size_t g_held_count;
static size_t g_held_cap;

static void held_clear(void) {
  for (size_t i = 0U; i < g_held_count; i++) femu_ps_stored_release(g_held[i].message);
  free(g_held);
  g_held = NULL;
  g_held_count = 0U;
  g_held_cap = 0U;
}

static bool held_push(femu_slice_t source, femu_slice_t topic, femu_ps_stored_t *message) {
  if (source.len > DLT_MAX_NAME || topic.len > DLT_MAX_NAME) return false;
  if (g_held_count == g_held_cap) {
    size_t cap = g_held_cap == 0U ? 16U : 2U * g_held_cap;
    held_t *grown = realloc(g_held, cap * sizeof(*grown));
    if (grown == NULL) return false;
    g_held = grown;
    g_held_cap = cap;
  }
  held_t *h = &g_held[g_held_count++];
  memcpy(h->source, source.ptr, source.len);
  h->source_len = source.len;
  memcpy(h->topic, topic.ptr, topic.len);
  h->topic_len = topic.len;
  h->message = femu_ps_stored_retain(message);
  return true;
}

static femu_ps_forward_t held_forward(const held_t *h) {
  femu_ps_forward_t forward;
  forward.source_subscription = femu_slice_from_bytes(h->source, h->source_len);
  forward.dead_letter_topic = femu_slice_from_bytes(h->topic, h->topic_len);
  forward.message = h->message;
  return forward;
}

static int hex_val(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  return -1;
}

/* Decodes hex in place (the field is at least twice as long as its bytes). */
static bool unhex(char *text, femu_slice_t *out) {
  size_t len = strlen(text);
  if (len % 2U != 0U) return false;
  uint8_t *bytes = (uint8_t *)text;
  for (size_t i = 0U; i < len / 2U; i++) {
    int hi = hex_val(text[2U * i]);
    int lo = hex_val(text[2U * i + 1U]);
    if (hi < 0 || lo < 0) return false;
    bytes[i] = (uint8_t)((hi << 4) | lo);
  }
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

static femu_ps_times_t parse_times(const char *logical, const char *delivery) {
  return femu_ps_times(strtoll(logical, NULL, 10), strtoll(delivery, NULL, 10));
}

static bool handle_numbers(FILE *out, femu_ps_registry_t *reg, char *field, femu_ps_error_t *err) {
  femu_ps_project_number_t numbers[DLT_MAX_NUMBERS];
  size_t count = 0U;
  if (strcmp(field, "-") != 0) {
    char *at = field;
    while (at != NULL) {
      if (count == DLT_MAX_NUMBERS) return false;
      char *next = strchr(at, ',');
      if (next != NULL) *next++ = '\0';
      char *eq = strchr(at, '=');
      if (eq == NULL) return false;
      *eq = '\0';
      if (!unhex(at, &numbers[count].project) || !unhex(eq + 1, &numbers[count].number)) return false;
      count++;
      at = next;
    }
  }
  return answer(out, femu_ps_set_project_numbers(reg, numbers, count, err), err);
}

static void put_attrs(FILE *out, const femu_ps_message_t *m) {
  if (m->attr_count == 0U) fputc('-', out);
  for (size_t i = 0U; i < m->attr_count; i++) {
    if (i > 0U) fputc(',', out);
    put_hex(out, m->attrs[i].key);
    fputc('=', out);
    put_hex(out, m->attrs[i].value);
  }
}

static bool handle_pull(FILE *out, femu_ps_registry_t *reg, char **f, femu_ps_error_t *err) {
  femu_slice_t sub;
  if (!unhex(f[2], &sub)) return false;
  femu_ps_pull_request_t request;
  memset(&request, 0, sizeof(request));
  request.max = (size_t)strtoull(f[3], NULL, 10);
  request.separate_unkeyed = strcmp(f[6], "1") == 0;
  femu_ps_pull_result_t result;
  femu_ps_pull_result_init(&result);
  size_t forwarded = 0U;
  if (!femu_ps_pull_forwarding(reg, sub, &request, parse_times(f[4], f[5]), &result, &forwarded, err)) {
    return answer(out, false, err);
  }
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
    fprintf(out, ":%lld:", (long long)r->message->publish_nanos);
    put_attrs(out, &r->message->message);
  }
  fputc('\t', out);
  if (result.dead_letter_count == 0U) fputc('-', out);
  femu_ps_sub_ref_t ref;
  bool have_ref = femu_ps_registry_sub_ref(reg, sub, &ref) && ref.config->has_dead_letter_policy;
  bool kept = true;
  for (size_t i = 0U; i < result.dead_letter_count; i++) {
    if (i > 0U) fputc(',', out);
    put_hex(out, result.dead_lettered[i]->message_id);
    /* A pull reserves only under a dead-letter policy, and forwarding leaves that policy as it was. */
    kept = kept && have_ref && held_push(sub, ref.config->dead_letter_topic, result.dead_lettered[i]);
  }
  fprintf(out, "\t%zu\n", forwarded);
  femu_ps_pull_result_free(&result);
  return kept;
}

static bool handle_pending(FILE *out, femu_ps_registry_t *reg, femu_ps_error_t *err) {
  femu_ps_forwards_t forwards;
  femu_ps_forwards_init(&forwards);
  if (!femu_ps_pending_dead_letters(reg, &forwards, err)) return answer(out, false, err);
  fprintf(out, "OK\t%d\t", femu_ps_has_pending_dead_letters(reg) ? 1 : 0);
  if (forwards.count == 0U) fputc('-', out);
  for (size_t i = 0U; i < forwards.count; i++) {
    if (i > 0U) fputc(',', out);
    put_hex(out, forwards.items[i].source_subscription);
    fputc(':', out);
    put_hex(out, forwards.items[i].dead_letter_topic);
    fputc(':', out);
    put_hex(out, forwards.items[i].message->message_id);
  }
  fputc('\n', out);
  femu_ps_forwards_free(&forwards);
  return true;
}

static bool held_index(const char *text, size_t *k) {
  char *end = NULL;
  unsigned long long v = strtoull(text, &end, 10);
  if (end == text || *end != '\0' || v >= g_held_count) return false;
  *k = (size_t)v;
  return true;
}

bool femu_ps_dead_letter_diff_handle(FILE *out, char **f, size_t nf) {
  femu_ps_registry_t *reg = femu_ps_registry_diff_registry();
  if (nf < 2U || strcmp(f[0], "DLT") != 0 || reg == NULL) return false;
  const char *op = f[1];
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  bool understood = false;
  size_t k = 0U;
  if (strcmp(op, "CLEAR") == 0 && nf == 2U) {
    held_clear();
    understood = answer(out, true, &err);
  } else if (strcmp(op, "IAM") == 0 && nf == 3U) {
    femu_ps_set_dead_letter_iam_enforcement(reg, strcmp(f[2], "1") == 0);
    understood = answer(out, true, &err);
  } else if (strcmp(op, "GRANTS") == 0 && nf == 3U) {
    femu_ps_set_dead_letter_grants_required(reg, strcmp(f[2], "1") == 0);
    understood = answer(out, true, &err);
  } else if (strcmp(op, "NUM") == 0 && nf == 3U) {
    understood = handle_numbers(out, reg, f[2], &err);
  } else if (strcmp(op, "AUTH") == 0 && nf == 4U) {
    femu_slice_t source;
    femu_slice_t topic;
    if (unhex(f[2], &source) && unhex(f[3], &topic)) {
      fprintf(out, "OK\t%d\n", femu_ps_dead_letter_authorized(reg, source, topic) ? 1 : 0);
      understood = true;
    }
  } else if (strcmp(op, "PULL") == 0 && nf == 7U) {
    understood = handle_pull(out, reg, f, &err);
  } else if (strcmp(op, "PEND") == 0 && nf == 2U) {
    understood = handle_pending(out, reg, &err);
  } else if (strcmp(op, "RETRY") == 0 && nf == 3U) {
    size_t forwarded = 0U;
    if (femu_ps_retry_pending_dead_letters(reg, strtoll(f[2], NULL, 10), &forwarded, &err)) {
      fprintf(out, "OK\t%zu\n", forwarded);
      understood = true;
    } else {
      understood = answer(out, false, &err);
    }
  } else if (strcmp(op, "HELD") == 0 && nf == 4U && held_index(f[2], &k)) {
    femu_ps_forward_t forward = held_forward(&g_held[k]);
    understood = answer(out, femu_ps_commit_dead_letter(reg, &forward, strtoll(f[3], NULL, 10), &err), &err);
  } else if (strcmp(op, "RES") == 0 && nf == 5U && held_index(f[2], &k)) {
    femu_ps_forward_t forward = held_forward(&g_held[k]);
    fprintf(out, "OK\t%d\n", femu_ps_can_commit_dead_letter(reg, &forward) ? 1 : 0);
    femu_ps_resume_dead_letter(reg, &forward, parse_times(f[3], f[4]));
    understood = true;
  }
  femu_ps_error_reset(&err);
  return understood;
}

void femu_ps_dead_letter_diff_end(void) { held_clear(); }
