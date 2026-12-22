/* The snapshot and seek commands of the Pub/Sub differential oracle (femu_ps_diff.h). They work on the registry of the
 * `REG` commands. Names, labels and data are hex; times are nanoseconds in decimal (`<l>` logical, `<d>` delivery).
 *
 *   SNP C <requested> <subscription> <labels> <now> create_snapshot -> OK <snapshot>
 *   SNP G <name> <now>                              get_snapshot -> OK <snapshot>
 *   SNP U <name> <labels> <now>                     update_snapshot -> OK <snapshot>
 *   SNP D <name> <now>                              delete_snapshot
 *   SNP L <project> <now>                           list_snapshots -> OK <names>
 *   SNP T <subscription> <time> <l> <d>             seek_to_time
 *   SNP S <subscription> <snapshot> <l> <d>         seek_to_snapshot
 *   SNP BIG <topic> <now> <count> <size>            publish of <count> messages of <size> bytes, the k-th all of
 *                                                   byte 'a' + k -> OK <first id> <last id>
 *   SNP STATE <projects>                            what `resources` reports for every project (",'-joined hex):
 *                                                   -> OK <snapshot bytes> <unacked roots> <snapshot roots>
 *                                                   <reclaimable bytes>; a root is <hex name>:<count>:<bytes>, joined
 *                                                   by ",", `-` when there is none
 *
 * <snapshot> is <name> <topic> <created> <expires> <labels>; <labels> is `-` or ","-joined <key>=<value>. */
#include "femu_ps_diff.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "femu_ps_error.h"
#include "femu_ps_snapshot.h"
#include "femu_ps_core_rules.h"
#include "femu_ps_core_words.h"

#define SNP_MAX_LABELS 16U
#define SNP_MAX_PROJECTS 8U
#define SNP_MAX_STORE 64U

typedef struct {
  uint8_t *ptrs[SNP_MAX_STORE];
  size_t count;
} store_t;

static void store_free(store_t *s) {
  for (size_t i = 0U; i < s->count; i++) free(s->ptrs[i]);
  s->count = 0U;
}

static bool unhex(store_t *store, const char *text, femu_slice_t *out) {
  size_t len = strlen(text);
  if (len % 2U != 0U || store->count == SNP_MAX_STORE) return false;
  uint8_t *bytes = malloc(len / 2U + 1U);
  if (bytes == NULL) return false;
  store->ptrs[store->count++] = bytes;
  for (size_t i = 0U; i < len / 2U; i++) {
    uint32_t hi = femu_ps_hex_digit((uint8_t)text[2U * i]);
    uint32_t lo = femu_ps_hex_digit((uint8_t)text[2U * i + 1U]);
    if (hi > 15U || lo > 15U) return false;
    bytes[i] = (uint8_t)(hi * 16U + lo);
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

static size_t split_at(char *text, char sep, char **items, size_t max) {
  size_t n = 0U;
  char *at = text;
  while (n < max) {
    items[n++] = at;
    char *next = strchr(at, sep);
    if (next == NULL) break;
    *next = '\0';
    at = next + 1;
  }
  return n;
}

static void put_mark(FILE *out, uint8_t mark) {
  if (mark != 0U) fputc(mark, out);
}

static bool parse_labels(store_t *store, char *field, femu_ps_attr_t *labels, size_t *count) {
  *count = 0U;
  if (strcmp(field, "-") == 0) return true;
  char *pairs[SNP_MAX_LABELS];
  size_t n = split_at(field, ',', pairs, SNP_MAX_LABELS);
  for (size_t i = 0U; i < n; i++) {
    size_t len = strlen(pairs[i]);
    size_t eq = femu_ps_core_find((const uint8_t *)pairs[i], 0U, len, '=');
    if (eq == len) return false;
    pairs[i][eq] = '\0';
    if (!unhex(store, pairs[i], &labels[i].key) || !unhex(store, pairs[i] + eq + 1U, &labels[i].value)) return false;
  }
  *count = n;
  return true;
}

static int64_t num(const char *text) { return strtoll(text, NULL, 10); }

static femu_ps_times_t times_of(const char *logical, const char *delivery) {
  return femu_ps_times(num(logical), num(delivery));
}

static bool put_snapshot(FILE *out, bool ok, const femu_ps_snapshot_t *s, femu_ps_error_t *err) {
  if (!ok) return answer(out, false, err);
  fputs("OK\t", out);
  put_hex(out, s->name);
  fputc('\t', out);
  put_hex(out, s->topic);
  fprintf(out, "\t%lld\t%lld\t", (long long)s->created_at_nanos, (long long)s->expire_at_nanos);
  put_mark(out, femu_ps_list_mark(0U, s->label_count, ','));
  for (size_t i = 0U; i < s->label_count; i++) {
    put_mark(out, femu_ps_list_mark(i, s->label_count, ','));
    put_hex(out, s->labels[i].key);
    fputc('=', out);
    put_hex(out, s->labels[i].value);
  }
  fputc('\n', out);
  return true;
}

/* Publishes the messages of a BIG command and writes the first and last ids. */
static void publish_big(FILE *out, femu_ps_registry_t *reg, femu_slice_t topic, const femu_ps_message_t *messages,
                        size_t count, int64_t now, femu_ps_error_t *err) {
  femu_ps_published_t published;
  femu_ps_published_init(&published);
  if (!femu_ps_publish(reg, topic, messages, count, now, &published, err)) {
    answer(out, false, err);
    return;
  }
  fputs("OK\t", out);
  put_hex(out, published.messages[0]->message_id);
  fputc('\t', out);
  put_hex(out, published.messages[count - 1U]->message_id);
  fputc('\n', out);
  femu_ps_published_free(&published);
}

static bool handle_big(FILE *out, femu_ps_registry_t *reg, femu_slice_t topic, char **f, femu_ps_error_t *err) {
  size_t count = (size_t)strtoull(f[4], NULL, 10);
  size_t size = (size_t)strtoull(f[5], NULL, 10);
  if (count == 0U || count > 16U || size > 10000000U) return false;
  uint8_t *data = malloc(count * (size + 1U));
  femu_ps_message_t *messages = calloc(count, sizeof(*messages));
  bool understood = data != NULL && messages != NULL;
  for (size_t k = 0U; understood && k < count; k++) {
    memset(data + k * (size + 1U), 'a' + (int)k, size);
    messages[k].data = femu_slice_from_bytes(data + k * (size + 1U), size);
  }
  if (understood) publish_big(out, reg, topic, messages, count, num(f[3]), err);
  free(data);
  free(messages);
  return understood;
}

/* `resources` (state.rs:579) of every project named: the snapshot bytes, the subscriptions with unacknowledged
 * messages, the snapshots of the projects and the reclaimable bytes of acknowledged messages. */
/* The subscriptions holding unacknowledged messages, `name:count:bytes` each; returns the acknowledged bytes. */
static uint64_t put_unacked(FILE *out, femu_ps_registry_t *reg) {
  uint64_t reclaimable = 0U;
  size_t written = 0U;
  size_t subs = femu_ps_registry_subscription_count(reg);
  for (size_t i = 0U; i < subs; i++) {
    femu_ps_sub_ref_t ref;
    femu_ps_registry_sub_ref_at(reg, i, &ref);
    size_t unacked = 0U;
    uint64_t unacked_bytes = 0U;
    uint64_t acked_bytes = 0U;
    femu_ps_sub_retention_accounting(ref.state, &unacked, &unacked_bytes, &acked_bytes);
    reclaimable += acked_bytes;
    if (unacked == 0U) continue;
    put_mark(out, femu_ps_list_mark(written++, 1U, ','));
    put_hex(out, ref.config->name);
    fprintf(out, ":%zu:%llu", unacked, (unsigned long long)unacked_bytes);
  }
  put_mark(out, femu_ps_list_mark(0U, written, ','));
  return reclaimable;
}

/* One project's snapshots, `name:count:bytes` each, after the `*written` already written. */
static bool put_project_snapshots(FILE *out, femu_ps_registry_t *reg, femu_slice_t project, size_t *written) {
  femu_ps_names_t names;
  /* The earliest instant: listing must not expire anything (`resources` does not). */
  if (!femu_ps_registry_list_snapshots(reg, project, INT64_MIN, &names)) return false;
  for (size_t i = 0U; i < names.count; i++) {
    femu_ps_snapshot_t view;
    const femu_ps_snap_capture_t *capture = NULL;
    if (!femu_ps_registry_snapshot_capture(reg, names.items[i], INT64_MIN, &view, &capture, NULL)) continue;
    uint64_t bytes = 0U;
    for (size_t k = 0U; k < capture->count; k++) bytes += capture->messages[k]->message.data.len;
    put_mark(out, femu_ps_list_mark((*written)++, 1U, ','));
    put_hex(out, view.name);
    fprintf(out, ":%zu:%llu", capture->count, (unsigned long long)bytes);
  }
  femu_ps_names_free(&names);
  return true;
}

static bool handle_state(FILE *out, femu_ps_registry_t *reg, store_t *store, char *field) {
  char *items[SNP_MAX_PROJECTS];
  size_t n = split_at(field, ',', items, SNP_MAX_PROJECTS);
  femu_slice_t projects[SNP_MAX_PROJECTS];
  for (size_t i = 0U; i < n; i++) {
    if (!unhex(store, items[i], &projects[i])) return false;
  }
  fprintf(out, "OK\t%llu\t", (unsigned long long)femu_ps_snapshot_retained_bytes(reg));
  uint64_t reclaimable = put_unacked(out, reg);
  fputc('\t', out);
  size_t written = 0U;
  for (size_t p = 0U; p < n; p++) {
    if (!put_project_snapshots(out, reg, projects[p], &written)) return false;
  }
  put_mark(out, femu_ps_list_mark(0U, written, ','));
  fprintf(out, "\t%llu\n", (unsigned long long)reclaimable);
  return true;
}
static void put_names(FILE *out, const femu_ps_names_t *names) {
  fputs("OK\t", out);
  put_mark(out, femu_ps_list_mark(0U, names->count, ','));
  for (size_t i = 0U; i < names->count; i++) {
    put_mark(out, femu_ps_list_mark(i, names->count, ','));
    put_hex(out, names->items[i]);
  }
  fputc('\n', out);
}

bool femu_ps_snapshot_diff_handle(FILE *out, char **f, size_t nf) {
  femu_ps_registry_t *reg = femu_ps_registry_diff_registry();
  if (nf < 3U || strcmp(f[0], "SNP") != 0 || reg == NULL) return false;
  uint32_t command = femu_ps_snp_command((const uint8_t *)f[1], strlen(f[1]), nf);
  store_t store;
  store.count = 0U;
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  femu_slice_t a;
  femu_slice_t b;
  femu_ps_attr_t labels[SNP_MAX_LABELS];
  size_t label_count = 0U;
  femu_ps_snapshot_t snapshot;
  femu_ps_names_t names;
  bool understood = true;
  if (command == 1U) { /* STATE */
    understood = handle_state(out, reg, &store, f[2]);
  } else if (!unhex(&store, f[2], &a)) {
    understood = false;
  } else {
    switch (command) {
      case 2U: /* C */
        understood = unhex(&store, f[3], &b) && parse_labels(&store, f[4], labels, &label_count);
        if (understood) {
          bool ok = femu_ps_create_snapshot(reg, a, b, labels, label_count, num(f[5]), &snapshot, &err);
          put_snapshot(out, ok, &snapshot, &err);
        }
        break;
      case 3U: { /* G */
        bool ok = femu_ps_registry_get_snapshot(reg, a, num(f[3]), &snapshot, &err);
        put_snapshot(out, ok, &snapshot, &err);
        break;
      }
      case 4U: /* U */
        understood = parse_labels(&store, f[3], labels, &label_count);
        if (understood) {
          bool ok = femu_ps_registry_update_snapshot(reg, a, labels, label_count, num(f[4]), &snapshot, &err);
          put_snapshot(out, ok, &snapshot, &err);
        }
        break;
      case 5U: /* D */
        answer(out, femu_ps_registry_delete_snapshot(reg, a, num(f[3]), &err), &err);
        break;
      case 6U: /* L */
        understood = femu_ps_registry_list_snapshots(reg, a, num(f[3]), &names);
        if (understood) {
          put_names(out, &names);
          femu_ps_names_free(&names);
        }
        break;
      case 7U: /* T */
        answer(out, femu_ps_seek_to_time(reg, a, num(f[3]), times_of(f[4], f[5]), &err), &err);
        break;
      case 8U: /* S */
        understood = unhex(&store, f[3], &b);
        if (understood) answer(out, femu_ps_seek_to_snapshot(reg, a, b, times_of(f[4], f[5]), &err), &err);
        break;
      case 9U: /* BIG */
        understood = handle_big(out, reg, a, f, &err);
        break;
      default: understood = false;
    }
  }
  femu_ps_error_reset(&err);
  store_free(&store);
  return understood;
}