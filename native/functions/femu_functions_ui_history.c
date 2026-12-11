#include "femu_functions_ui_history.h"

#include <stdlib.h>

void femu_ui_history_append(femu_ui_history_t *history, size_t capacity, const femu_ui_invocation_t *record) {
  if (history->records == NULL) {
    history->records = calloc(capacity, sizeof(*history->records));
    if (history->records == NULL) return;
  }
  size_t slot = (history->head + history->count) % capacity;
  history->records[slot] = *record;
  if (history->count == capacity) history->head = (history->head + 1U) % capacity;
  else history->count++;
}

void femu_ui_history_destroy(femu_ui_history_t *history) {
  free(history->records);
  *history = (femu_ui_history_t){0};
}

const femu_ui_invocation_t *femu_ui_history_at(const femu_ui_history_t *history, size_t capacity, size_t index) {
  return &history->records[(history->head + index) % capacity];
}
