#ifndef FEMU_RTBDATA_SCALAR_H
#define FEMU_RTBDATA_SCALAR_H

#include "femu_rtdb_node.h"

/* Tree output and priority text use the same scalar. A missing priority has no value to render. */
static inline bool rtbdata_priority_leaf(const femu_rtdb_priority_t *priority, _out femu_rtdb_leaf_t *leaf)
  _ensures(return == (priority->kind != FEMU_RTDB_PRIORITY_NONE))
  _ensures(leaf->kind == (!return ? FEMU_RTDB_LEAF_BOOL :
                          (priority->kind == FEMU_RTDB_PRIORITY_NUMBER ? FEMU_RTDB_LEAF_NUMBER : FEMU_RTDB_LEAF_STRING)))
  _ensures(!leaf->boolean)
  _ensures(leaf->number.is_double == (leaf->kind == FEMU_RTDB_LEAF_NUMBER && priority->number.is_double))
  _ensures(leaf->number.i == (leaf->kind == FEMU_RTDB_LEAF_NUMBER ? priority->number.i : 0))
  _ensures(leaf->kind == FEMU_RTDB_LEAF_NUMBER ==> (_Bool)_inline_pulse($(leaf->number.d) == $(priority->number.d)))
  _ensures(leaf->kind != FEMU_RTDB_LEAF_NUMBER ==> (_Bool)_inline_pulse($(leaf->number.d) == Float64.of_literal "0"))
  _ensures(leaf->text == (leaf->kind == FEMU_RTDB_LEAF_STRING ? priority->text : NULL))
  _ensures(leaf->text_len == (leaf->kind == FEMU_RTDB_LEAF_STRING ? priority->text_len : 0))
{
  leaf->kind = FEMU_RTDB_LEAF_BOOL;
  leaf->boolean = false;
  leaf->number.is_double = false;
  leaf->number.i = 0;
  leaf->number.d = 0.0;
  leaf->text = NULL;
  leaf->text_len = 0U;
  if (priority->kind == FEMU_RTDB_PRIORITY_NONE) return false;
  if (priority->kind == FEMU_RTDB_PRIORITY_NUMBER) {
    leaf->kind = FEMU_RTDB_LEAF_NUMBER;
    leaf->number = priority->number;
  } else {
    leaf->kind = FEMU_RTDB_LEAF_STRING;
    leaf->text = priority->text;
    leaf->text_len = priority->text_len;
  }
  return true;
}

/* The string view still borrows from the leaf. The arena writer copies its bytes before publishing the result. */
static inline void rtbdata_leaf_json(const femu_rtdb_leaf_t *leaf, _out femu_rtdb_json_t *json)
  _ensures(json->kind == (leaf->kind == FEMU_RTDB_LEAF_STRING ? FEMU_RTDB_JSON_STRING :
                          (leaf->kind == FEMU_RTDB_LEAF_NUMBER ? FEMU_RTDB_JSON_NUMBER : FEMU_RTDB_JSON_BOOL)))
  _ensures(json->boolean == (json->kind == FEMU_RTDB_JSON_BOOL && leaf->boolean))
  _ensures(json->number.is_double == (json->kind == FEMU_RTDB_JSON_NUMBER && leaf->number.is_double))
  _ensures(json->number.i == (json->kind == FEMU_RTDB_JSON_NUMBER ? leaf->number.i : 0))
  _ensures(json->kind == FEMU_RTDB_JSON_NUMBER ==> (_Bool)_inline_pulse($(json->number.d) == $(leaf->number.d)))
  _ensures(json->kind != FEMU_RTDB_JSON_NUMBER ==> (_Bool)_inline_pulse($(json->number.d) == Float64.of_literal "0"))
  _ensures(json->text == (json->kind == FEMU_RTDB_JSON_STRING ? leaf->text : NULL))
  _ensures(json->text_len == (json->kind == FEMU_RTDB_JSON_STRING ? leaf->text_len : 0))
  _ensures(json->count == 0 && json->members == NULL && json->items == NULL)
{
  json->kind = FEMU_RTDB_JSON_BOOL;
  json->boolean = false;
  json->number.is_double = false;
  json->number.i = 0;
  json->number.d = 0.0;
  json->text = NULL;
  json->text_len = 0U;
  json->items = NULL;
  json->members = NULL;
  json->count = 0U;
  if (leaf->kind == FEMU_RTDB_LEAF_STRING) {
    json->kind = FEMU_RTDB_JSON_STRING;
    json->text = leaf->text;
    json->text_len = leaf->text_len;
  } else if (leaf->kind == FEMU_RTDB_LEAF_NUMBER) {
    json->kind = FEMU_RTDB_JSON_NUMBER;
    json->number = leaf->number;
  } else {
    json->boolean = leaf->boolean;
  }
}

#endif
