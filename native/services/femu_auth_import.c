/* Imported password hashes as an account stores them, and their check at a password sign-in.
 *
 * Reference: fireemu-adapter-http `identity_toolkit/password_hash.rs` (`encode`, `decode`, `ImportedHashes::verify`).
 * An account's `passwordHash` member holds either this emulator's own digest (64 hexadecimal characters) or, for a
 * hash `accounts:batchCreate` imported, a JSON object: the request's hash spec with the row's hash and salt. The two
 * cannot be confused: the object starts with `{`. */
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "femu_auth_internal.h"
#include "femu_auth_import_scan.h"
#include "femu_auth_extra_scan.h"
#include "femu_crypto.h"
#include "femu_pwhash.h"

static void imp_put_uint(femu_sbuf_t *b, const char *name, uint64_t value) {
  char text[64];
  int n = snprintf(text, sizeof(text), ",\"%s\":%" PRIu64, name, value);
  size_t length = femu_auth_format_length(n, sizeof(text));
  if (length == 0U) b->oom = true;
  else (void)femu_sbuf_put(b, text, length);
}

static bool imp_put_bytes(femu_sbuf_t *b, const char *name, femu_slice_t raw, femu_arena_t *arena) {
  femu_slice_t text = femu_slice_from_cstr("");
  if (raw.len > 0U && femu_base64_std_encode(raw, arena, &text) != FEMU_CRYPTO_OK) return false;
  (void)femu_sbuf_puts(b, ",\"");
  (void)femu_sbuf_puts(b, name);
  (void)femu_sbuf_puts(b, "\":\"");
  (void)femu_sbuf_put(b, text.ptr, text.len);
  (void)femu_sbuf_put_byte(b, '"');
  return true;
}

bool auth_password_hash_is_imported(femu_slice_t stored) {
  return femu_auth_hash_text_imported(stored.ptr, stored.len);
}

bool auth_imported_hash_encode(const femu_pwhash_spec_t *spec,
                               femu_slice_t hash,
                               femu_slice_t salt,
                               femu_arena_t *arena,
                               femu_slice_t *out_stored) {
  femu_sbuf_t b;
  size_t capacity = femu_auth_import_size(hash.len, salt.len, SIZE_MAX);
  if (capacity == 0U) return false;
  femu_sbuf_init(&b, arena, capacity);
  /* Algorithm 0 is the unspecified spec: a hash kept as the password credential that no password matches. */
  (void)femu_sbuf_puts(&b, "{\"v\":1");
  imp_put_uint(&b, "a", spec != NULL ? (uint64_t)spec->algorithm : 0ULL);
  bool ok = true;
  if (spec != NULL) {
    imp_put_uint(&b, "f", (uint64_t)spec->family);
    imp_put_uint(&b, "o", (uint64_t)spec->salt_first);
    imp_put_uint(&b, "r", spec->rounds);
    imp_put_uint(&b, "m", spec->memory_cost);
    imp_put_uint(&b, "n", spec->log_n);
    imp_put_uint(&b, "b", spec->block_size);
    imp_put_uint(&b, "p", spec->parallelization);
    imp_put_uint(&b, "d", spec->dk_len);
    imp_put_uint(&b, "t", (uint64_t)spec->variant);
    imp_put_uint(&b, "w", spec->version);
    imp_put_uint(&b, "i", spec->iterations);
    imp_put_uint(&b, "k", spec->memory_kib);
    imp_put_uint(&b, "l", spec->parallelism);
    imp_put_uint(&b, "h", spec->hash_len);
    ok = imp_put_bytes(&b, "key", spec->key, arena) && imp_put_bytes(&b, "sep", spec->separator, arena) &&
         imp_put_bytes(&b, "ad", spec->associated_data, arena);
  }
  ok = ok && imp_put_bytes(&b, "hash", hash, arena) && imp_put_bytes(&b, "salt", salt, arena);
  (void)femu_sbuf_put_byte(&b, '}');
  if (!ok) {
    femu_sbuf_free(&b);
    return false;
  }
  return femu_sbuf_finish_arena(&b, out_stored);
}

/* Stored bytes: 1 when read, 0 when the member is not what `encode` writes, -1 when the arena is exhausted. */
static int imp_bytes(const femu_json_val_t *obj, const char *name, femu_arena_t *arena, femu_slice_t *out) {
  const femu_json_val_t *v = femu_json_object_get(obj, femu_slice_from_cstr(name));
  *out = femu_slice_from_bytes((const uint8_t *)"", 0U);
  bool text = v != NULL && v->kind == FEMU_JSON_STRING;
  bool valid = text && femu_pwhash_base64_valid(v->u.str_val);
  bool decoded = valid && femu_pwhash_base64_decode(v->u.str_val, arena, out);
  return femu_auth_import_bytes(text, valid, decoded);
}

/* The spec, hash and salt of a stored text: 1 when read, 0 when it holds no spec a password could match (the
 * unspecified one, or text `encode` did not write), -1 when the arena is exhausted. */
static int imp_decode(femu_slice_t stored,
                      femu_arena_t *arena,
                      femu_pwhash_spec_t *spec,
                      femu_slice_t *hash,
                      femu_slice_t *salt) {
  femu_json_val_t doc;
  femu_slice_t copy = femu_svc_arena_dup(arena, stored);
  if (copy.ptr == NULL) return -1;
  if (femu_json_parse(copy, arena, &doc) != FEMU_JSON_OK || doc.kind != FEMU_JSON_OBJECT) return 0;
  /* Each stored number within its `max` (`femu_auth_imported_number_ok`); the unspecified algorithm 0 matches no
   * password. */
  uint64_t n[15];
  static const struct {
    const char *name;
    uint64_t max;
  } kNumbers[15] = {{"a", FEMU_PWHASH_ARGON2}, {"f", FEMU_PWHASH_FAMILY_SHA512}, {"o", 1U},          {"r", UINT32_MAX},
                    {"m", UINT8_MAX},          {"n", UINT8_MAX},                 {"b", UINT32_MAX},  {"p", UINT32_MAX},
                    {"d", UINT32_MAX},         {"t", FEMU_ARGON2_ID},            {"w", UINT32_MAX},  {"i", UINT32_MAX},
                    {"k", UINT32_MAX},         {"l", UINT32_MAX},                {"h", UINT32_MAX}};
  for (size_t i = 0U; i < 15U; i++) {
    const femu_json_val_t *v = femu_json_object_get(&doc, femu_slice_from_cstr(kNumbers[i].name));
    bool is_int = v != NULL && v->kind == FEMU_JSON_INT64;
    if (!femu_auth_imported_number_ok(is_int, is_int ? v->u.int64_val : 0, kNumbers[i].max)) return 0;
    n[i] = (uint64_t)v->u.int64_val;
  }
  if (n[0] == 0ULL) return 0;
  memset(spec, 0, sizeof(*spec));
  spec->algorithm = (femu_pwhash_algorithm_t)n[0];
  spec->family = (femu_pwhash_family_t)n[1];
  spec->salt_first = n[2] == 1ULL;
  spec->rounds = (uint32_t)n[3];
  spec->memory_cost = (uint8_t)n[4];
  spec->log_n = (uint8_t)n[5];
  spec->block_size = (uint32_t)n[6];
  spec->parallelization = (uint32_t)n[7];
  spec->dk_len = (uint32_t)n[8];
  spec->variant = (femu_argon2_variant_t)n[9];
  spec->version = (uint32_t)n[10];
  spec->iterations = (uint32_t)n[11];
  spec->memory_kib = (uint32_t)n[12];
  spec->parallelism = (uint32_t)n[13];
  spec->hash_len = (uint32_t)n[14];
  const char *names[5] = {"key", "sep", "ad", "hash", "salt"};
  femu_slice_t *outs[5] = {&spec->key, &spec->separator, &spec->associated_data, hash, salt};
  int read = 1;
  for (size_t i = 0U; i < 5U && read == 1; i++) read = imp_bytes(&doc, names[i], arena, outs[i]);
  return read;
}

_Static_assert(AUTH_IMPORTED_NO_MATCH == FEMU_AUTH_IMPORTED_STEP_NO_MATCH && AUTH_IMPORTED_FAILURE == FEMU_AUTH_IMPORTED_STEP_FAILURE &&
                   AUTH_IMPORTED_OOM == FEMU_AUTH_IMPORTED_STEP_OOM && FEMU_AUTH_IMPORTED_STEP_DERIVE > AUTH_IMPORTED_OOM,
               "the steps of femu_auth_imported_step are verdicts");

/* A test build counts the derivations: the service is single-threaded, so each one holds every other request for
 * its duration, and the tests pin how many a request can cause (`test_strict_auth_4_one_derivation`). */
#ifdef FEMU_TEST_ALLOC_COUNTERS
static size_t g_imp_derivations;
size_t femu_auth_import_debug_derivations(void) {
  return g_imp_derivations;
}
#endif

auth_imported_verdict_t auth_imported_hash_check(bool strict, femu_slice_t stored, femu_slice_t password, femu_arena_t *arena) {
  femu_pwhash_spec_t spec;
  femu_slice_t hash, salt;
  int read = imp_decode(stored, arena, &spec, &hash, &salt);
  /* An HMAC without a key cannot be computed: production accepts HMAC_SHA512 so at import and fails the sign-in.
   * Outside the work bounds nothing is derived: strict fails the sign-in, the emulator profile answers no match.
   * The spec is read only when it was decoded, and the bounds only when they decide. */
  bool hmac_without_key = read == 1 && spec.algorithm == FEMU_PWHASH_HMAC && spec.key.len == 0U;
  bool within = read == 1 && !hmac_without_key && femu_pwhash_within_work_bounds(&spec, hash);
  uint32_t step = femu_auth_imported_step((int32_t)read, hmac_without_key, within, strict);
  if (step != FEMU_AUTH_IMPORTED_STEP_DERIVE) return (auth_imported_verdict_t)step;
#ifdef FEMU_TEST_ALLOC_COUNTERS
  g_imp_derivations++;
#endif
  return femu_pwhash_verify(&spec, password, salt, hash) ? AUTH_IMPORTED_MATCH : AUTH_IMPORTED_NO_MATCH;
}
