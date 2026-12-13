#ifndef FEMU_FUNCTIONS_UI_HISTORY_H
#define FEMU_FUNCTIONS_UI_HISTORY_H

#include <stddef.h>
#include <stdint.h>

#define FEMU_UI_HISTORY_LIMIT 1000U
#define FEMU_UI_DEAD_LETTER_LIMIT 500U

typedef struct {
  uint64_t event_id;
  uint64_t sequence;
  uint32_t attempt;
  char function[128];
  char http_method[32];
  char outcome[384];
} femu_ui_invocation_t;

typedef struct {
  femu_ui_invocation_t *records;
  size_t head, count;
} femu_ui_history_t;

void femu_ui_history_append(femu_ui_history_t *history, size_t capacity, const femu_ui_invocation_t *record);
void femu_ui_history_destroy(femu_ui_history_t *history);
const femu_ui_invocation_t *femu_ui_history_at(const femu_ui_history_t *history, size_t capacity, size_t index);

#endif
