#ifndef FEMU_RTDB_RULES_EVAL_H
#define FEMU_RTDB_RULES_EVAL_H

/* Realtime Database Security Rules: the read and write decisions of loaded rules (RTDB-13), as the official emulator
 * (firebase-database-emulator v4.11.2) makes them.
 *
 * Reference: fireemu-core-database/src/rules/mod.rs:267-547 (the cascades and `.validate`) and rules/eval.rs (one
 * expression).
 *
 * - `.read` and `.write` cascade: the first rule that is true on the way from the root down to the location allows,
 *   and a rule further down cannot take it back.
 * - `.validate` does not cascade. A write must satisfy the `.validate` rule of every node it leaves non-null on the
 *   way from the root to the written location and below it.
 * - An exact key matches before a `$wildcard`, which binds the key to its name.
 * - Any error while an expression runs (a member of a non-object, a comparison of different types, the bounds below,
 *   memory running out) makes the rule false, negated or not: a request is never allowed by an error.
 *
 * Evaluation leaves the database trees intact. Namespace-owned rules collect diagnostic results. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_rtdb_node.h"
#include "femu_rtdb_path.h"
#include "femu_rtdb_query.h"
#include "femu_rtdb_rules.h"
#include "femu_rtdb_tree.h"
#include "pal.h"

/* The most work one evaluation of one rule may do, in units (eval.rs:203): every string read from the data or the
 * claims, joined, compared, searched, converted or replaced is charged by its length, every copy of the claims or of
 * a nested value by its size, and the building of a location by its keys. */
#define FEMU_RTDB_RULES_MAX_WORK ((uint64_t)1U << 30)
/* The longest string an operation (`replace`, `+`, a case change, `encodeURL`) may build, in UTF-16 units (bytes of
 * UTF-8 text, which are never fewer) (eval.rs:680). */
#define FEMU_RTDB_RULES_MAX_STRING_UNITS ((size_t)1U << 26)

/* The kind of read a rule judges (eval.rs `ReadKind`): it decides the ordering a read without a query has. */
typedef enum {
  FEMU_RTDB_READ_GET = 0, /* a REST `GET`: ordered by key */
  FEMU_RTDB_READ_STREAM,  /* an event stream, a realtime listen or `get`: ordered by priority */
  FEMU_RTDB_READ_CHECK,   /* a write, or the read a conditional write checks: not ordered */
} femu_rtdb_read_kind_t;

/* Who asks, and when (`Requester`). */
typedef struct {
  /* `auth`: the claims as the server shows them (`uid`, `provider`, `token`, ...), built only from a credential that
   * was verified; NULL (or a JSON `null`) for no user. */
  const femu_rtdb_json_t *auth;
  /* `now`, in milliseconds. */
  int64_t now;
  /* The emulator profile's dialect of regular expressions (rules/mod.rs:151). */
  bool jar_dialect;
} femu_rtdb_requester_t;

/* `can_read_as`: whether `who` may read `path` (with `query`, NULL for none) in `tree` (NULL: nothing is stored). A
 * read of `<path>/.priority` is judged as a read of a child of `<path>`. */
bool femu_rtdb_rules_can_read(const femu_rtdb_rules_t *rules, const femu_rtdb_tree_t *tree,
                              const femu_rtdb_path_t *path, const femu_rtdb_query_t *query,
                              femu_rtdb_read_kind_t kind, const femu_rtdb_requester_t *who);

/* `can_write`: whether `who` may make the write that turns `before` into `after` (either NULL: nothing stored), at
 * the locations `written` (one for a set, one per entry of an update). Every location needs a `.write` that allows
 * it, and then every one must validate. A write of `<path>/.priority` is judged as a write of `<path>`. */
bool femu_rtdb_rules_can_write(const femu_rtdb_rules_t *rules, const femu_rtdb_tree_t *before,
                               const femu_rtdb_tree_t *after, const femu_rtdb_path_t *written, size_t count,
                               const femu_rtdb_requester_t *who);

/* `index_on`: the `.indexOn` names declared for `path` (`*count` of them; NULL and 0 when none). */
const femu_rtdb_rules_name_t *femu_rtdb_rules_index_on(const femu_rtdb_rules_t *rules, const femu_rtdb_path_t *path,
                                                       size_t *count);

/* --- Parts the tests reach --- */

/* `number_text`: a number as the official emulator prints it: an integer that a 64-bit integer holds after Java's
 * saturating cast as that integer, anything else as Java's `Double.toString`. Writes at most 32 bytes and a NUL;
 * the length. */
size_t femu_rtdb_rules_number_text(double n, char out[32]);

/* `java_case`: `text` (UTF-8, `len` bytes) lower- or uppercased as Java 21 does it, in a malloc'ed `*out` of
 * `*out_len` bytes. False when the reference refuses it (a code point Java 21 and newer Unicode map differently, a
 * `Σ` whose neighbours are not plain in a lowercase, a result above `room` bytes) or memory ran out. */
bool femu_rtdb_rules_java_case(const uint8_t *text, size_t len, bool lower, size_t room, uint8_t **out,
                               size_t *out_len);

#ifndef C2PULSE
#include "femu_rtdb_rules_java_int_scan.h"
#include "femu_rtdb_rules_string_case.h"
/* `java_int`: `text` as Java's `Integer.parseInt` reads it (a sign, then decimal digits of any script): the proved
 * femu_rtdb_rules_java_int_digits over the table of Java's decimal digits. `*out` is 0 when it is refused. */
#define femu_rtdb_rules_java_int(text, len, out)                                                              \
  femu_rtdb_rules_java_int_digits(&kFemuRtdbRulesDecimalDigit[0][0],                                          \
                                  sizeof(kFemuRtdbRulesDecimalDigit) / sizeof(kFemuRtdbRulesDecimalDigit[0]), \
                                  (text), (len), (out))
#endif

/* `charge` (C-with-PAL kernel): whether `amount` more units keep the work `work` within FEMU_RTDB_RULES_MAX_WORK;
 * a charge that does not fit adds nothing and is an error. */
bool femu_rtdb_rules_charge_fits(uint64_t work, uint64_t amount)
  _ensures(return == (work <= 1073741824 && amount <= 1073741824 - work));

bool femu_rtdb_coverage_fits(uint32_t count, uint32_t used, uint32_t bytes)
  _ensures(return == (count < 64 && used <= 65536 && bytes <= 65536 - used));

/* Test hook: the most work any one rule evaluation has done since the last reset, and the reset. */
uint64_t femu_rtdb_rules_debug_work_high_water(void);
void femu_rtdb_rules_debug_reset_work_high_water(void);
/* Test hook: the `n`th allocation of the evaluator from now on fails (1 is the next one); 0 disarms it. */
void femu_rtdb_rules_eval_debug_fail_at(size_t n);

#endif
