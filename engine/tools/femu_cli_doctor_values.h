#ifndef FEMU_CLI_DOCTOR_VALUES_H
#define FEMU_CLI_DOCTOR_VALUES_H

#include "femu_json.h"
#include "femu_cli_doctor_rules.h"

/* Only read the active union member. The CBMC harness exercises all JSON tags and missing fields. */
static size_t count(const femu_json_val_t *v) { return v && v->kind == FEMU_JSON_ARRAY ? v->u.array_val.count : 0; }
static bool yes(const femu_json_val_t *v) { return v && v->kind == FEMU_JSON_BOOL && v->u.bool_val; }
static bool positive(const femu_json_val_t *v) {
  if (!v) return false;
  bool u = v->kind == FEMU_JSON_UINT64, i = v->kind == FEMU_JSON_INT64;
  return femu_doctor_quantity(u, i, u ? v->u.uint64_val : 0, i ? v->u.int64_val : 0, true);
}

#endif
