#ifndef FEMU_PB_RAW_VALUE_H
#define FEMU_PB_RAW_VALUE_H

#include "femu_order_key.h"

/* Internal wire tree. Slices borrow the input and nodes live in the caller's arena. */
typedef struct pb_raw_value pb_raw_value_t;
typedef struct pb_raw_array_node pb_raw_array_node_t;
typedef struct pb_raw_map_node pb_raw_map_node_t;

struct pb_raw_array_node {
  pb_raw_array_node_t *next;
  pb_raw_value_t *elem;
};

struct pb_raw_map_node {
  pb_raw_map_node_t *next;
  femu_slice_t key;
  pb_raw_value_t *val; /* NULL if `MapEntry` omitted field 2 (`value`) */
  size_t seq_order;
};

typedef struct pb_message_part {
  struct pb_message_part *next;
  femu_slice_t payload;
} pb_message_part_t;

struct pb_raw_value {
  bool retain_pipeline_messages;
  uint32_t active_fno; /* 0 if unset */
  union {
    struct {
      pb_message_part_t *head;
      pb_message_part_t *tail;
    } message;
    uint64_t u64_val;
    femu_slice_t slice_val;
    struct {
      int64_t seconds;
      int32_t nanos;
    } ts;
    struct {
      double lat;
      double lng;
    } gp;
    struct {
      pb_raw_array_node_t *head;
      pb_raw_array_node_t *tail;
      size_t count;
    } arr;
    struct {
      pb_raw_map_node_t *head;
      pb_raw_map_node_t *tail;
      size_t count;
    } map;
  } u;
};

femu_codec_err_t femu_pb_decode_raw_value(femu_slice_t wire, femu_arena_t *arena, bool retain_pipeline_messages, pb_raw_value_t *root);

#endif
