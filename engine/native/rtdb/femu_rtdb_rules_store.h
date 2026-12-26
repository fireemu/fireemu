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

/* The bytes at `n` spell the three letters `a b c`. */
#define FEMU_RTDB_CLAIM_IS3(n, a, b, c) ((n)[0] == (a) && (n)[1] == (b) && (n)[2] == (c))
/* The claims the reference keeps out of `auth.token`'s custom claims: sub, uid, iat, exp, nbf, aud, iss, jti,
 * auth_time and firebase. */
#define FEMU_RTDB_CLAIM_RESERVED(n, len)                                                                         \
  (((len) == 3 && (FEMU_RTDB_CLAIM_IS3(n, 115, 117, 98) || FEMU_RTDB_CLAIM_IS3(n, 117, 105, 100) ||             \
                   FEMU_RTDB_CLAIM_IS3(n, 105, 97, 116) || FEMU_RTDB_CLAIM_IS3(n, 101, 120, 112) ||             \
                   FEMU_RTDB_CLAIM_IS3(n, 110, 98, 102) || FEMU_RTDB_CLAIM_IS3(n, 97, 117, 100) ||              \
                   FEMU_RTDB_CLAIM_IS3(n, 105, 115, 115) || FEMU_RTDB_CLAIM_IS3(n, 106, 116, 105))) ||          \
   ((len) == 9 && (n)[0] == 97 && (n)[1] == 117 && (n)[2] == 116 && (n)[3] == 104 && (n)[4] == 95 &&             \
    (n)[5] == 116 && (n)[6] == 105 && (n)[7] == 109 && (n)[8] == 101) ||                                         \
   ((len) == 8 && (n)[0] == 102 && (n)[1] == 105 && (n)[2] == 114 && (n)[3] == 101 && (n)[4] == 98 &&            \
    (n)[5] == 97 && (n)[6] == 115 && (n)[7] == 101))

typedef struct femu_rtdb_rules_store femu_rtdb_rules_store_t;

typedef struct {
  /* Snapshots share a compiled version. A changed source always gets a new version. */
  bool inherited;
  size_t *owners;
  uint8_t *ns;
  size_t ns_len;
  uint8_t *text;
  size_t text_len;
  femu_rtdb_rules_t *rules;
} femu_rtdb_binding_t;

struct femu_rtdb_rules_store {
  femu_rtdb_binding_t *items;
  size_t count;
  size_t cap;
  const femu_rtdb_rules_store_t *fallback;
};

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

/* The number of namespaces with rules, and the name and the text the `index`-th was loaded from. */
size_t femu_rtdb_rules_store_count(const femu_rtdb_rules_store_t *store);
femu_slice_t femu_rtdb_rules_store_at(const femu_rtdb_rules_store_t *store, size_t index, femu_slice_t *text);

/* Removes any rules loaded for `ns`. */
void femu_rtdb_rules_store_remove(femu_rtdb_rules_store_t *store, femu_slice_t ns);

/* `auth_from_claims`: the `auth` of a user whose token holds the claims `claims_json`, in `arena`: `token` the claims,
 * `provider` from `firebase.sign_in_provider` (else `anonymous`), then every claim that is not reserved as a member of
 * its own, then `uid` from `sub`. False when the claims name no user (no string `sub`; under the emulator profile an
 * `iat` the official emulator does not read as a number, under strict an `iat` that is no number) or memory ran out
 * (`*oom`). */
bool femu_rtdb_auth_from_claims(femu_slice_t claims_json, bool strict, femu_arena_t *arena,
                                const femu_rtdb_json_t **auth, bool *oom, const femu_rtdb_json_t **raw);

/* Whether `name` is a claim that stays in `auth.token` only (`RESERVED_CLAIMS`). */
bool femu_rtdb_claim_is_reserved(_array const uint8_t *name, size_t len)
  _requires(name._length == len)
  _ensures(return == FEMU_RTDB_CLAIM_RESERVED(name, len));

#endif
