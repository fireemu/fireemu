#ifndef FEMU_RTDB_RULES_STORE_H
#define FEMU_RTDB_RULES_STORE_H

/* The rules loaded for each namespace and the `auth` rules see (fireemu-adapter-database/src/access.rs
 * `LoadedRules`, `set_rules`, `auth_from_claims`).
 *
 * A namespace holds the text it was loaded from (read as UTF-8, each maximal malformed part U+FFFD, as
 * `String::from_utf8_lossy` reads the body of `PUT /.settings/rules.json`) and the compiled rules. Loading the text a
 * namespace already holds keeps what it holds; a text that does not compile changes nothing. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_arena.h"
#include "femu_rtdb_json.h"
#include "femu_rtdb_rules.h"
#include "femu_slice.h"

typedef struct femu_rtdb_rules_store femu_rtdb_rules_store_t;

/* An empty store; NULL when memory ran out. */
femu_rtdb_rules_store_t *femu_rtdb_rules_store_create(void);
void femu_rtdb_rules_store_destroy(femu_rtdb_rules_store_t *store);

/* The rules of `ns`, NULL when none were loaded; `*text` (may be NULL) the text they were loaded from. */
const femu_rtdb_rules_t *femu_rtdb_rules_store_get(const femu_rtdb_rules_store_t *store, femu_slice_t ns,
                                                   femu_slice_t *text);

typedef enum {
  FEMU_RTDB_RULES_SET_OK = 0,
  /* The text does not compile: `*detail` (malloc'ed, free it) is the reference's 400 text. */
  FEMU_RTDB_RULES_SET_REFUSED,
  FEMU_RTDB_RULES_SET_OOM,
} femu_rtdb_rules_set_t;

/* `set_rules`: loads `body` (any bytes) as the rules of `ns`. */
femu_rtdb_rules_set_t femu_rtdb_rules_store_set(femu_rtdb_rules_store_t *store, femu_slice_t ns, const uint8_t *body,
                                                size_t len, char **detail, size_t *detail_len);

/* `auth_from_claims`: the `auth` of a user whose token holds the claims `claims_json`, in `arena`: `token` the claims,
 * `provider` from `firebase.sign_in_provider` (else `anonymous`), then every claim that is not reserved as a member of
 * its own, then `uid` from `sub`. False when the claims name no user (no string `sub`; under the emulator profile an
 * `iat` the official emulator does not read as a number, under strict an `iat` that is no number) or memory ran out
 * (`*oom`). */
bool femu_rtdb_auth_from_claims(femu_slice_t claims_json, bool strict, femu_arena_t *arena,
                                const femu_rtdb_json_t **auth, bool *oom);

/* Whether `name` is a claim that stays in `auth.token` only (`RESERVED_CLAIMS`). */
bool femu_rtdb_claim_is_reserved(const uint8_t *name, size_t len);

#endif
