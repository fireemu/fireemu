#ifndef FEMU_STORAGE_CONFIG_H
#define FEMU_STORAGE_CONFIG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_arena.h"
#include "femu_json.h"
#include "femu_slice.h"
#include "pal.h"

/* The `storage` settings the strict profile reads (reference `config.rs` `storage_buckets`, `storage_public_buckets`,
 * `storage_default_bucket`, `storage_cors`, `storage_signed_url_keys`; `storage.rs` `StorageRulesRegistry` setters;
 * `storage_cors.rs` `BucketCors`; `storage_signature.rs` `SignerKeys`). The configuration file fills one object; the
 * server reads it through `femu_services_t.storage_settings` (`NULL`: every default). Key material is never formatted:
 * every error names the field or file, never its contents. */

/* Reference config range leaves 4 MiB of body overhead below INT32_MAX. */
#define FEMU_STORAGE_CONFIG_MAX_OBJECT_BYTES UINT64_C(2143289343)
#define FEMU_STORAGE_CONFIG_DEFAULT_OBJECT_BYTES UINT64_C(268435456)

/* `storage.defaultBucket` (`storage::DefaultBuckets`): which default bucket names exist under strict. */
typedef enum {
  FEMU_STORAGE_DEFAULT_BUCKETS_BOTH = 0,
  FEMU_STORAGE_DEFAULT_BUCKETS_FIREBASESTORAGE_APP = 1,
  FEMU_STORAGE_DEFAULT_BUCKETS_APPSPOT_COM = 2
} femu_storage_default_buckets_t;

/* `storage_cors.rs`: `MAX_RULES`, `MAX_ENTRIES`, `MAX_ENTRY_BYTES`, `DEFAULT_MAX_AGE_SECONDS`. */
#define FEMU_STORAGE_CORS_MAX_RULES 100U
#define FEMU_STORAGE_CORS_MAX_ENTRIES 100U
#define FEMU_STORAGE_CORS_MAX_ENTRY_BYTES 512U
#define FEMU_STORAGE_CORS_DEFAULT_MAX_AGE 3600U

/* `storage_signature.rs`: `MAX_KEYS`, `MAX_KEY_FILE_BYTES`. */
#define FEMU_STORAGE_SIGNER_MAX_KEYS 32U
#define FEMU_STORAGE_SIGNER_MAX_FILE_BYTES (64U * 1024U)
/* The longest `client_email` a service-account file ties its key to. */
#define FEMU_STORAGE_SIGNER_MAX_EMAIL 256U

typedef struct {
  femu_slice_t *items;
  size_t count;
} femu_storage_names_t;

/* One entry of a bucket's `cors` list. */
typedef struct {
  femu_storage_names_t origins;
  femu_storage_names_t methods;
  femu_storage_names_t response_headers;
  uint32_t max_age_seconds;
} femu_storage_cors_rule_t;

/* The `cors` list of one bucket; no rule is a bucket with no CORS configuration. */
typedef struct {
  femu_slice_t bucket;
  const femu_storage_cors_rule_t *rules;
  size_t rule_count;
} femu_storage_bucket_cors_t;

/* A registered V4 signing key: an RSA-2048 modulus (exponent 65537), and the service account it belongs to when the
 * file named one (a credential of another account then never selects it). */
typedef struct {
  uint8_t n_be[256];
  bool has_email;
  size_t email_len;
  char email[FEMU_STORAGE_SIGNER_MAX_EMAIL + 1U];
} femu_storage_signer_key_t;

typedef struct femu_storage_settings {
  femu_arena_t arena; /* Owns every name, rule and path below */
  femu_storage_names_t buckets;        /* `storage.buckets` */
  femu_storage_names_t public_buckets; /* `storage.publicBuckets` */
  femu_storage_default_buckets_t default_buckets;
  femu_storage_bucket_cors_t *cors;    /* `storage.cors`, in bucket-name order */
  size_t cors_count;
  femu_storage_names_t signed_url_key_paths; /* `storage.signedUrlKeys`, read by `femu_storage_settings_load_keys` */
  femu_storage_signer_key_t keys[FEMU_STORAGE_SIGNER_MAX_KEYS];
  size_t key_count;
} femu_storage_settings_t;

/* A new settings object with every default, or `NULL` when out of memory. */
femu_storage_settings_t *femu_storage_settings_new(void);
/* Frees it and wipes the registered keys; `NULL` is ignored. */
void femu_storage_settings_free(femu_storage_settings_t *s);

/* Which list `femu_storage_settings_add_bucket` appends to. */
typedef enum { FEMU_STORAGE_LIST_BUCKETS = 0, FEMU_STORAGE_LIST_PUBLIC_BUCKETS = 1, FEMU_STORAGE_LIST_KEY_PATHS = 2 } femu_storage_list_t;

/* Appends `name` to `list` unless it is listed already (each once, in first-seen order). `false` when out of memory. */
bool femu_storage_settings_add(femu_storage_settings_t *s, femu_storage_list_t list, femu_slice_t name);

/* Parse into the supplied arena so runtime overrides can live for one request. */
bool femu_storage_parse_cors(femu_arena_t *arena, const femu_json_val_t *rules, femu_storage_bucket_cors_t *out,
                             char *err, size_t err_cap);

/* Reads one bucket's `cors` list as `BucketCors::from_json` does and stores it under `bucket` (a later list for the
 * same bucket replaces the earlier one). On a refusal `err` holds the reference's text without the
 * `storage.cors[...]` prefix (`must be an array of CORS rules`, `[1]: has an unknown key ...`). */
bool femu_storage_settings_set_cors(femu_storage_settings_t *s,
                                    femu_slice_t bucket,
                                    const femu_json_val_t *rules,
                                    char *err,
                                    size_t err_cap);

/* Registers the key a file holds (`SignerKeys::add_file_contents`): a PEM public key (`PUBLIC KEY`, `RSA PUBLIC
 * KEY`), a PEM private key (`PRIVATE KEY`, `RSA PRIVATE KEY`, only the public half kept), a service-account JSON
 * (`private_key`, `client_email`) or an RSA JWK (`n`, `e`). This build verifies RSA-2048 with exponent 65537 only;
 * another size or exponent is refused. `err` never quotes the contents. */
bool femu_storage_settings_add_key(femu_storage_settings_t *s, femu_slice_t contents, char *err, size_t err_cap);

/* Reads every file `storage.signedUrlKeys` names (`main.rs` `load_signer_keys`). On a failure `err` holds
 * `storage.signedUrlKeys[<i>] <path>: <why>`. */
bool femu_storage_settings_load_keys(femu_storage_settings_t *s, char *err, size_t err_cap);

/* Lookups (`s` may be `NULL`: every default). */
bool femu_storage_settings_lists(const femu_storage_settings_t *s, femu_storage_list_t list, femu_slice_t name);
femu_storage_default_buckets_t femu_storage_settings_default_buckets(const femu_storage_settings_t *s);
/* 明示設定がある場合だけ新しいドメインを使う。 */
static inline bool sc_app_suffix(femu_storage_default_buckets_t buckets)
  _ensures(return == (buckets == 1))
{
  return buckets == FEMU_STORAGE_DEFAULT_BUCKETS_FIREBASESTORAGE_APP;
}

static inline const char *femu_storage_default_suffix(const femu_storage_settings_t *settings) {
  return sc_app_suffix(femu_storage_settings_default_buckets(settings))
             ? "firebasestorage.app" : "appspot.com";
}

/* The configured CORS of `bucket`, or `NULL` when `storage.cors` does not list it. */
const femu_storage_bucket_cors_t *femu_storage_settings_cors(const femu_storage_settings_t *s, femu_slice_t bucket);

/* `name::bucket_name_violation`: why Cloud Storage would refuse `name` as a bucket name, or `NULL`. */
const char *femu_storage_bucket_name_violation(femu_slice_t name);

/* --- CORS decisions (`BucketCors::actual` / `BucketCors::preflight`) --- */

#define FEMU_STORAGE_CORS_MAX_HEADERS 6U

typedef struct {
  femu_slice_t name[FEMU_STORAGE_CORS_MAX_HEADERS];
  femu_slice_t value[FEMU_STORAGE_CORS_MAX_HEADERS];
  size_t count;
} femu_storage_cors_headers_t;

/* The headers of an actual answer to `Origin: origin` and `method`; `false` when no rule matches (or out of memory). */
bool femu_storage_cors_actual(const femu_storage_bucket_cors_t *cors,
                              femu_slice_t origin,
                              femu_slice_t method,
                              femu_arena_t *arena,
                              femu_storage_cors_headers_t *out);

/* The headers of a preflight answer (`request_headers` is the `Access-Control-Request-Headers` value when
 * `has_request_headers`); `false` when no rule matches. */
bool femu_storage_cors_preflight(const femu_storage_bucket_cors_t *cors,
                                 femu_slice_t origin,
                                 femu_slice_t request_method,
                                 bool has_request_headers,
                                 femu_slice_t request_headers,
                                 femu_arena_t *arena,
                                 femu_storage_cors_headers_t *out);

/* --- Which CORS policy a request falls under (`storage.rs` `route`, `is_json_api_endpoint`, `cors_bucket`) --- */

typedef struct {
  /* `is_json_api_endpoint`: the strict profile answers with the JSON API's own CORS policy. */
  bool json_api_endpoint;
  /* `cors_bucket`: the bucket the request names (decoded), whether the path is the Firebase API's (`/v0/`) and
   * whether the route is a JSON API one. `has_bucket` is `false` for a route naming no bucket. */
  bool has_bucket;
  femu_slice_t bucket;
  bool firebase;
  bool json_api_route;
} femu_storage_cors_route_t;

/* Classifies `method` and the raw `path` as the reference's router does (an `OPTIONS` stands for the methods a
 * preflight may precede). The bucket is copied into `arena`; `false` only when out of memory. */
bool femu_storage_cors_route(femu_slice_t method, femu_slice_t path, femu_arena_t *arena, femu_storage_cors_route_t *out);

#endif
