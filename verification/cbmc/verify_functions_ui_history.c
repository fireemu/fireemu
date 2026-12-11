#include <assert.h>

#include "../../native/functions/femu_functions_ui_history.c"

void proof_functions_ui_history_retention(void) {
  femu_ui_history_t history = {0};
  const size_t capacity = 2;
  for (uint64_t event = 1; event <= 3; event++) {
    const femu_ui_invocation_t row = {.event_id = event};
    const size_t before = history.count;
    femu_ui_history_append(&history, capacity, &row);
    if (history.records == NULL) {
      assert(before == 0 && history.count == 0 && history.head == 0);
    } else {
      assert(history.count == (before == capacity ? capacity : before + 1));
      assert(femu_ui_history_at(&history, capacity, history.count - 1)->event_id == event);
      if (history.count == capacity) {
        assert(femu_ui_history_at(&history, capacity, 0)->event_id == event - 1);
      }
    }
  }
  femu_ui_history_destroy(&history);
  assert(history.count == 0 && history.head == 0 && history.records == NULL);
}
