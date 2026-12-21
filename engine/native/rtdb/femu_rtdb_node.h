#ifndef FEMU_RTDB_NODE_H
#define FEMU_RTDB_NODE_H

/* Values of the Realtime Database tree (fireemu-core-database/src/node.rs, json.rs).
 *
 * A location holds nothing, a leaf (boolean, number or string) or a non-empty set of children; either may carry a
 * priority (a number or a string). A node never holds an empty set of children: writing `null` removes a child and
 * every parent left without children, and a priority cannot outlive the value it belongs to.
 *
 * `femu_rtdb_json_t` is the parsed JSON value the transports hand to the tree and read back from it (the reference's
 * `Json`). The tree borrows it for the duration of a call; the reader of request bodies (a later unit) builds it. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_rtdb_number.h"
#include "femu_rtdb_server_value.h"

#define FEMU_RTDB_VALUE_KEY ".value"

/* The deepest nesting of a JSON value the tree reads (the reference's body parser refuses deeper bodies,
 * adapter-database/src/json_parse.rs MAX_NESTING); a deeper value is refused as invalid data. */
#define FEMU_RTDB_JSON_MAX_NESTING 512U

typedef struct femu_rtdb_json femu_rtdb_json_t;

/* One member of an object. */
typedef struct {
  const uint8_t *key;
  size_t key_len;
  const femu_rtdb_json_t *value;
} femu_rtdb_member_t;

/* A parsed JSON value. The members of an object are sorted by the bytes of their keys and the keys are distinct, as
 * the reference's `BTreeMap` holds them (femu_rtdb_json_sort_members puts them in that form). */
struct femu_rtdb_json {
  femu_rtdb_json_kind_t kind;
  bool boolean;                        /* FEMU_RTDB_JSON_BOOL */
  femu_rtdb_number_t number;           /* FEMU_RTDB_JSON_NUMBER */
  const uint8_t *text;                 /* FEMU_RTDB_JSON_STRING */
  size_t text_len;
  const femu_rtdb_json_t *const *items; /* FEMU_RTDB_JSON_ARRAY: `count` items */
  const femu_rtdb_member_t *members;   /* FEMU_RTDB_JSON_OBJECT: `count` members */
  size_t count;
};

typedef enum {
  FEMU_RTDB_LEAF_BOOL = 1,
  FEMU_RTDB_LEAF_NUMBER,
  FEMU_RTDB_LEAF_STRING,
} femu_rtdb_leaf_kind_t;

/* A leaf value. `text` borrows from the tree and is valid until the tree's next write. */
typedef struct {
  femu_rtdb_leaf_kind_t kind;
  bool boolean;
  femu_rtdb_number_t number;
  const uint8_t *text;
  size_t text_len;
} femu_rtdb_leaf_t;

typedef enum {
  FEMU_RTDB_PRIORITY_NONE = 0,
  FEMU_RTDB_PRIORITY_NUMBER,
  FEMU_RTDB_PRIORITY_STRING,
} femu_rtdb_priority_kind_t;

/* A priority. A `.priority` member of written data is stored as a double; a priority written to
 * `<location>/.priority` keeps its type (node.rs:266-272). */
typedef struct {
  femu_rtdb_priority_kind_t kind;
  femu_rtdb_number_t number;
  const uint8_t *text;
  size_t text_len;
} femu_rtdb_priority_t;

/* What a location holds. */
typedef struct {
  bool exists;
  bool has_children; /* exists: a set of children (true) or a leaf (false) */
  femu_rtdb_leaf_t leaf;
  femu_rtdb_priority_t priority;
} femu_rtdb_node_info_t;

/* How a node is rendered as JSON (node.rs `Format`). */
typedef enum {
  /* Values only: children whose keys are dense array indexes become an array. */
  FEMU_RTDB_FORMAT_PLAIN = 0,
  /* Priorities as `.priority`, prioritized leaves as `.value`, index-keyed children kept as objects. */
  FEMU_RTDB_FORMAT_EXPORT,
} femu_rtdb_format_t;

/* The logical byte charge of one node and of one child key besides its bytes (node.rs `retained_bytes`: the sizes of
 * the reference's inline-priority node and of its `String` on a 64-bit target). */
#define FEMU_RTDB_NODE_CHARGE_BYTES 56U
#define FEMU_RTDB_KEY_CHARGE_BYTES 24U

#endif
