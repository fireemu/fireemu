#ifndef FEMU_RTDB_QUERY_H
#define FEMU_RTDB_QUERY_H

/* Queries: the order of children, range bounds and limits (fireemu-core-database/src/query.rs).
 *
 * A query orders the children of a location by priority (the default), by key, by value or by the value at a
 * descendant path, breaking ties by key. Index values order as absent < `false` < `true` < numbers < strings <
 * nodes with children (all equal); numbers by value whatever their form, strings in UTF-16 code unit order, keys as
 * femu_rtdb_name_compare. Bounds compare `(value, key)` pairs: a bound without a key name starts before every key of
 * its value (`startAt`, `endBefore`) or ends after all of them (`endAt`, `startAfter`). `limitToFirst` keeps the
 * first children of the range, `limitToLast` the last ones.
 *
 * A query borrows its bound values, key names and nothing else; they must outlive it. Strings are bytes with a
 * length: a NUL or a control character in a bound value or a key name is compared like any other byte and matches
 * no stored key. The transports decide which parameters they accept; this file checks only that the bounds fit the
 * order (femu_rtdb_query_validate). */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_rtdb_error.h"
#include "femu_rtdb_node.h"
#include "femu_rtdb_path.h"
#include "femu_rtdb_tree.h"
#include "femu_slice.h"
#include "pal.h"

/* What children are ordered by. */
typedef enum {
  FEMU_RTDB_ORDER_PRIORITY = 0, /* `$priority`, the SDK default */
  FEMU_RTDB_ORDER_KEY,          /* `$key` */
  FEMU_RTDB_ORDER_VALUE,        /* `$value` */
  FEMU_RTDB_ORDER_CHILD,        /* the value at a descendant path */
} femu_rtdb_order_t;

/* The key half of a bound. */
typedef enum {
  FEMU_RTDB_BOUND_KEY_MIN = 0, /* before every key */
  FEMU_RTDB_BOUND_KEY_MAX,     /* after every key */
  FEMU_RTDB_BOUND_KEY_NAME,    /* a key name */
} femu_rtdb_bound_key_t;

/* One end of a range. */
typedef struct {
  bool present;
  const femu_rtdb_json_t *value; /* the index value: `null`, a boolean, a number or a string */
  femu_rtdb_bound_key_t key_kind;
  const uint8_t *key; /* FEMU_RTDB_BOUND_KEY_NAME */
  size_t key_len;
  bool inclusive; /* whether children equal to the bound are inside the range */
} femu_rtdb_bound_t;

typedef enum {
  FEMU_RTDB_LIMIT_NONE = 0,
  FEMU_RTDB_LIMIT_FIRST,
  FEMU_RTDB_LIMIT_LAST,
} femu_rtdb_limit_kind_t;

/* A query on the children of one location. */
typedef struct {
  femu_rtdb_order_t order;
  femu_rtdb_path_t child; /* FEMU_RTDB_ORDER_CHILD: the path below each child */
  femu_rtdb_bound_t start;
  femu_rtdb_bound_t end;
  femu_rtdb_limit_kind_t limit_kind;
  uint32_t limit;
} femu_rtdb_query_t;

/* The value a child is ordered by. The kinds are in their order. */
typedef enum {
  FEMU_RTDB_INDEX_ABSENT = 0,
  FEMU_RTDB_INDEX_BOOL,
  FEMU_RTDB_INDEX_NUMBER,
  FEMU_RTDB_INDEX_STRING,
  FEMU_RTDB_INDEX_CHILDREN,
} femu_rtdb_index_kind_t;

/* `text` borrows from the tree (valid until its next write) or from a bound. */
typedef struct {
  femu_rtdb_index_kind_t kind;
  bool boolean;
  femu_rtdb_number_t number;
  const uint8_t *text;
  size_t text_len;
} femu_rtdb_index_t;

/* The children a query selects, in query order. Release with femu_rtdb_query_result_destroy. */
typedef struct {
  femu_slice_t *keys;
  size_t count;
} femu_rtdb_query_result_t;

/* --- C-with-PAL kernels --- */

/* The order of two ranks (index kinds, booleans): -1, 0 or 1. */
int femu_rtdb_rank_cmp(uint32_t a, uint32_t b)
  _ensures(a < b ==> return == -1)
  _ensures(a > b ==> return == 1)
  _ensures(a == b ==> return == 0);

/* A lexicographic step: `primary` unless it ties, then `secondary`. */
int femu_rtdb_order_then(int primary, int secondary)
  _ensures(primary != 0 ==> return == primary)
  _ensures(primary == 0 ==> return == secondary);

/* The order of a child against the key half of a bound of its own value: after a bound that starts before every key
 * (`key_kind` 0), before one that ends after every key (1), and by the key names otherwise (`name_cmp`). */
int femu_rtdb_bound_key_tie(uint32_t key_kind, int name_cmp)
  _ensures(key_kind == 0 ==> return == 1)
  _ensures(key_kind == 1 ==> return == -1)
  _ensures(key_kind > 1 ==> return == name_cmp);

/* Whether a child that compares to a bound as `ord` is on the inner side of it: after a start, before an end, or
 * equal to an inclusive bound. */
bool femu_rtdb_bound_admits(int ord, bool inclusive, bool is_start)
  _ensures(ord == 0 ==> return == inclusive)
  _ensures(ord > 0 ==> return == is_start)
  _ensures(ord < 0 ==> return == !is_start);

/* --- Building a query --- */

/* A query in `order` without bounds or a limit (`QueryParams::ordered_by`). `child` is the path below each child for
 * FEMU_RTDB_ORDER_CHILD and is ignored (NULL allowed) otherwise; NULL there means the child itself. */
void femu_rtdb_query_init(femu_rtdb_query_t *query, femu_rtdb_order_t order, const femu_rtdb_path_t *child);

/* `startAt`, `startAfter`, `endAt`, `endBefore`, `equalTo` with a value and an optional key name (`key` NULL: none).
 * A later call replaces the bound an earlier one set on the same side. */
void femu_rtdb_query_start_at(femu_rtdb_query_t *query, const femu_rtdb_json_t *value, const uint8_t *key,
                              size_t key_len);
void femu_rtdb_query_start_after(femu_rtdb_query_t *query, const femu_rtdb_json_t *value, const uint8_t *key,
                                 size_t key_len);
void femu_rtdb_query_end_at(femu_rtdb_query_t *query, const femu_rtdb_json_t *value, const uint8_t *key,
                            size_t key_len);
void femu_rtdb_query_end_before(femu_rtdb_query_t *query, const femu_rtdb_json_t *value, const uint8_t *key,
                                size_t key_len);
void femu_rtdb_query_equal_to(femu_rtdb_query_t *query, const femu_rtdb_json_t *value, const uint8_t *key,
                              size_t key_len);

/* The parts of a query a limit setter leaves as they were. */
#define FEMU_RTDB_QUERY_KEEPS_ORDER_AND_BOUNDS(q)                                                                   \
  ((q)->order == _old((q)->order) && (q)->child.len == _old((q)->child.len) &&                                   \
   (q)->child.depth == _old((q)->child.depth) && (q)->start.present == _old((q)->start.present) &&               \
   (q)->start.value == _old((q)->start.value) && (q)->start.key_kind == _old((q)->start.key_kind) &&             \
   (q)->start.key == _old((q)->start.key) && (q)->start.key_len == _old((q)->start.key_len) &&                   \
   (q)->start.inclusive == _old((q)->start.inclusive) && (q)->end.present == _old((q)->end.present) &&           \
   (q)->end.value == _old((q)->end.value) && (q)->end.key_kind == _old((q)->end.key_kind) &&                     \
   (q)->end.key == _old((q)->end.key) && (q)->end.key_len == _old((q)->end.key_len) &&                           \
   (q)->end.inclusive == _old((q)->end.inclusive))

/* `limitToFirst(n)` and `limitToLast(n)`; any `n` is taken (0 selects nothing, a limit above the number of children
 * selects the whole range and reserves nothing for the excess). */
void femu_rtdb_query_limit_to_first(femu_rtdb_query_t *query, uint32_t n)
  _ensures(FEMU_RTDB_QUERY_KEEPS_ORDER_AND_BOUNDS(query))
  _ensures(query->limit_kind == 1 && query->limit == n);
void femu_rtdb_query_limit_to_last(femu_rtdb_query_t *query, uint32_t n)
  _ensures(FEMU_RTDB_QUERY_KEEPS_ORDER_AND_BOUNDS(query))
  _ensures(query->limit_kind == 2 && query->limit == n);

/* `validate`: FEMU_RTDB_ERR_INVALID_QUERY unless every bound fits the order. A bound value is `null`, a boolean, a
 * number or a string; with FEMU_RTDB_ORDER_KEY it is a string without a key name; with FEMU_RTDB_ORDER_PRIORITY it
 * is not a boolean. */
femu_rtdb_err_t femu_rtdb_query_validate(const femu_rtdb_query_t *query);

/* --- Running a query --- */

/* `run`: the children of the node at `path` the query selects, in query order, in `*out` (initialized here; empty
 * when the location holds nothing or a leaf). The query must be valid. At most `limit` candidates are held at a time.
 * FEMU_RTDB_ERR_OOM when memory ran out (`*out` is then empty). */
femu_rtdb_err_t femu_rtdb_query_run(const femu_rtdb_query_t *query, const femu_rtdb_tree_t *tree,
                                    const femu_rtdb_path_t *path, femu_rtdb_query_result_t *out);

void femu_rtdb_query_result_destroy(femu_rtdb_query_result_t *result);

/* The value the query orders the child `key` of `parent` by; false (and an absent value) when there is no such
 * child. With FEMU_RTDB_ORDER_KEY the value is always absent: the key alone decides. */
bool femu_rtdb_query_index(const femu_rtdb_query_t *query, const femu_rtdb_tree_t *tree,
                           const femu_rtdb_path_t *parent, const uint8_t *key, size_t key_len,
                           femu_rtdb_index_t *out);

/* The order of two index values: -1, 0 or 1. */
int femu_rtdb_index_cmp(const femu_rtdb_index_t *a, const femu_rtdb_index_t *b);

/* `compare_children`: the query order of two children given their index values (femu_rtdb_query_index). */
int femu_rtdb_query_compare_children(const femu_rtdb_query_t *query, const uint8_t *key_a, size_t key_a_len,
                                     const femu_rtdb_index_t *a, const uint8_t *key_b, size_t key_b_len,
                                     const femu_rtdb_index_t *b);

/* Whether a child with this key and index value is inside the bounds of the query (the limit aside). */
bool femu_rtdb_query_in_range(const femu_rtdb_query_t *query, const uint8_t *key, size_t key_len,
                              const femu_rtdb_index_t *index);

#if defined(FEMU_TEST_ALLOC_COUNTERS) && !defined(C2PULSE)
/* Test hooks: the `n`th allocation of the queries from now on fails (1 is the next one), 0 disarms it; and the
 * largest number of candidates a run held at a time and the number of children it visited since the hook was last set. */
void femu_rtdb_query_debug_fail_at(size_t n);
size_t femu_rtdb_query_debug_steps(void);
size_t femu_rtdb_query_debug_max_held(void);
size_t femu_rtdb_query_debug_visited(void);
#endif

#endif
