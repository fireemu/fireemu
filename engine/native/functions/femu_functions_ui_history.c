#include "femu_fn_core_rules.h"
#include "femu_functions_ui_history.h"

#include <stdlib.h>

void femu_ui_history_append(femu_ui_history_t *history, size_t capacity, const femu_ui_invocation_t *record) {
  if (history->records == NULL) {
    history->records = calloc(capacity, sizeof(*history->records));
    if (history->records == NULL) return;
  }
  size_t slot = (size_t)femu_fn_ring_at(history->head, history->count, capacity);
  history->records[slot] = *record;
  if (history->count == capacity) history->head = (size_t)femu_fn_ring_at(history->head, 1U, capacity);
  else history->count++;
}

void femu_ui_history_destroy(femu_ui_history_t *history) {
  free(history->records);
  *history = (femu_ui_history_t){0};
}

const femu_ui_invocation_t *femu_ui_history_at(const femu_ui_history_t *history, size_t capacity, size_t index) {
  return &history->records[femu_fn_ring_at(history->head, index, capacity)];
}
