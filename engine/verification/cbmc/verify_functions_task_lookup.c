#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#undef memcpy
#undef memmove
#undef memset
#undef snprintf
#undef vsnprintf

#include "FemuFunctionsSpec.c"
#include "femu_functions.c"

size_t nondet_size(void);
uint32_t nondet_u32(void);
uint8_t nondet_u8(void);

void proof_functions_task_lookup(void) {
  size_t head = nondet_size(), path = nondet_size(), suffix = nondet_size();
  __CPROVER_assume(head > 0U);
  __uint128_t size = (__uint128_t)head + path + suffix;
  assert(femu_fn_task_key_size(head, path, suffix, SIZE_MAX) == (size > SIZE_MAX ? 0U : (size_t)size));
  uint8_t raw[4];
  size_t length = nondet_u32();
  __CPROVER_assume(length <= sizeof(raw));
  size_t start = 0U;
  for (size_t i = 0U; i < length; i++) {
    raw[i] = nondet_u8();
    if (raw[i] == '/') start = i + 1U;
  }
  femu_slice_t resource = femu_slice_from_bytes(raw, length);
  assert(femu_fn_task_leaf_offset(raw, length) == start);
  femu_mut_slice_t key = femu_fn_task_new_key("q", "", resource);
  if (key.ptr == NULL) {
    assert(key.len == 0U);
  } else {
    assert(key.len == 2U + length && key.ptr[0] == 'q' && key.ptr[1] == 0U);
    femu_slice_t name = femu_fn_task_key_name(key);
    assert(name.ptr == key.ptr + 2U && femu_slice_eq(name, resource));
    femu_slice_t leaf = femu_fn_task_leaf(name);
    assert(leaf.ptr == name.ptr + start && leaf.len == length - start);
    femu_fn_event_record_t active = {.task_dispatch = true, .task_emulator_key = key};
    femu_fn_event_record_t history = {0};
    fn_record_clone_meta(&history, &active);
    assert(history.task_emulator_key.ptr == NULL && history.task_emulator_key.len == 0U);
    fn_record_free_payloads(&active);
    assert(active.task_emulator_key.ptr == NULL && active.task_emulator_key.len == 0U);
    fn_record_free_payloads(&history);
  }

  femu_slice_t empty = {0};
  assert(femu_fn_task_leaf(empty).ptr == NULL);
  femu_mut_slice_t prefixed = femu_fn_task_new_key("r", "x/", empty);
  if (prefixed.ptr != NULL) {
    assert(prefixed.len == 4U && prefixed.ptr[0] == 'r' && prefixed.ptr[1] == 0U);
    assert(prefixed.ptr[2] == 'x' && prefixed.ptr[3] == '/');
    free(prefixed.ptr);
  }

  uint8_t a[] = "q\0a/i", b[] = "q\0b/i", peer[] = "r\0a/i";
  femu_fn_event_record_t records[3] = {
      {.task_dispatch = true, .task_emulator_key = {a, sizeof(a) - 1U}, .state = FEMU_FN_EV_PENDING},
      {.task_dispatch = true, .task_emulator_key = {b, sizeof(b) - 1U}, .state = FEMU_FN_EV_PENDING},
      {.task_dispatch = true, .task_emulator_key = {peer, sizeof(peer) - 1U}, .state = FEMU_FN_EV_PENDING,
       .task_queue_index = 1U},
  };
  femu_fn_outbox_t box = {.active_count = 3U, .active = records};
  uint32_t selector = nondet_u32();
  __CPROVER_assume(selector <= 4U);
  const char *selectors[] = {NULL, "i", "a/i", "b/i", "c/i"};
  femu_slice_t id = femu_slice_from_cstr(selectors[selector]);
  bool first = selector <= 2U, second = selector <= 1U || selector == 3U;
  assert(femu_fn_outbox_run_tasks_now(&box, 0U, id) == (uint32_t)first + (uint32_t)second);
  assert(records[0].task_run_now == first && records[1].task_run_now == second && !records[2].task_run_now);
  assert(femu_fn_outbox_run_tasks_now(&box, 0U, id) == 0U);
}
