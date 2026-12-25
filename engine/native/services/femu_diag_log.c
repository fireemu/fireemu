#include "femu_diag_log.h"
#include "femu_diag_redact.h"
#include "femu_json_text_scan.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

static const char k_names[] = FEMU_DIAG_NAMES;

size_t femu_diag_shown(femu_slice_t text, bool key) {
  if (text.len == 0U) return 0U;
  const uint8_t *names = (const uint8_t *)k_names;
  size_t n = femu_diag_cut(names, sizeof k_names - 1U, text.ptr, text.len, key);
  if (key) return n;

  /* Even a short value on a different host must be hidden. Never skip an earlier credential. */
  static const char marker[] = "?create_composite=";
  static const char origin[] = "https://console.firebase.google.com/";
  size_t pos = 0U;
  while (pos < n) {
    const uint8_t *mark = memchr(text.ptr + pos, '?', n - pos);
    if (!mark) return n;
    pos = (size_t)(mark - text.ptr);
    if (text.len - pos < sizeof marker - 1U) return n;
    if (memcmp(mark, marker, sizeof marker - 1U)) {
      pos++;
      continue;
    }
    size_t start = pos + sizeof marker - 1U;
    size_t url = pos;
    while (url && text.ptr[url - 1U] > 32U && text.ptr[url - 1U] != 127U) url--;
    if (pos - url < sizeof origin - 1U || memcmp(text.ptr + url, origin, sizeof origin - 1U))
      return n < start ? n : start;
    pos = start;
    if (n != start && n != start - (sizeof("composite=") - 1U)) continue;
    size_t end = femu_diag_index_end(text.ptr, text.len, start);
    if (end - start < FEMU_DIAG_RUN || femu_diag_listed(names, sizeof k_names - 1U, text.ptr, text.len, start, false)) return n;
    n = end + femu_diag_cut(names, sizeof k_names - 1U, text.ptr + end, text.len - end, false);
    pos = end;
  }
  return n;
}

/* `text`, NUL-terminated in `out`. One that does not fit is redacted first, then cut at a character and marked. */
static void keep(char *out, size_t cap, femu_slice_t text) {
  size_t n = text.len;
  bool cut = n >= cap;
  if (cut) {
    if (n > cap * 4U) text.len = cap * 4U;
    n = femu_diag_shown(text, false);
    if (n > cap - 4U) n = femu_utf8_cut(text.ptr, cap - 4U);
  }
  if (n != 0U) memcpy(out, text.ptr, n);
  memcpy(out + n, "...", cut ? 4U : 0U);
  out[cut ? n + 3U : n] = '\0';
}

void femu_diag_log_denial(femu_diag_log_t *log, const char *service, const char *method, femu_slice_t path,
                          femu_slice_t location, bool signed_in, femu_slice_t uid, const char *reason) {
  if (log->entries == NULL) log->entries = calloc(FEMU_DIAG_DENIALS, sizeof *log->entries);
  if (log->entries == NULL) return;
  femu_diag_denial_t next;
  memset(&next, 0, sizeof next);
  next.count = 1U;
  next.signed_in = signed_in;
  keep(next.service, sizeof next.service, femu_slice_from_cstr(service));
  keep(next.method, sizeof next.method, femu_slice_from_cstr(method));
  keep(next.path, sizeof next.path, path);
  keep(next.location, sizeof next.location, location);
  keep(next.uid, sizeof next.uid, uid);
  keep(next.reason, sizeof next.reason, femu_slice_from_cstr(reason));

  femu_diag_denial_t *newest = &log->entries[log->total == 0U ? 0U : femu_diag_slot(log->total, 0U)];
  bool same = newest->signed_in == signed_in && !strcmp(newest->service, next.service) &&
              !strcmp(newest->method, next.method) && !strcmp(newest->path, next.path) &&
              !strcmp(newest->location, next.location) && !strcmp(newest->uid, next.uid) &&
              !strcmp(newest->reason, next.reason);
  if (femu_diag_repeats(log->total, same, newest->count)) {
    next.count = newest->count + 1U;
  } else {
    log->total++;
    newest = &log->entries[femu_diag_slot(log->total, 0U)];
  }
  struct timespec now;
  if (clock_gettime(CLOCK_REALTIME, &now) == 0) {
    next.seconds = (int64_t)now.tv_sec;
    next.nanos = (uint32_t)now.tv_nsec;
  }
  *newest = next;
}

const femu_diag_denial_t *femu_diag_log_at(const femu_diag_log_t *log, size_t back) {
  if (log->entries == NULL || back >= femu_diag_kept(log->total)) return NULL;
  return &log->entries[femu_diag_slot(log->total, back)];
}

void femu_diag_log_destroy(femu_diag_log_t *log) {
  free(log->entries);
  *log = (femu_diag_log_t){0};
}
