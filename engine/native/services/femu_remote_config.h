#ifndef FEMU_REMOTE_CONFIG_H
#define FEMU_REMOTE_CONFIG_H
#include <stdint.h>
#include <stdbool.h>
#include "pal.h"

#define FEMU_RC_LIMIT 300U

static inline uint32_t femu_rc_slot(uint64_t number)
  _ensures(return < 300)
  _ensures((_specint)return == (number == 0 ? 18446744073709551615 : (_specint)number - 1) % 300)
{
  uint64_t index = number == 0ULL ? UINT64_MAX : number - 1ULL;
  return (uint32_t)(index % 300ULL);
}

static inline bool femu_rc_hex_append(uint64_t value, uint8_t digit, _out uint64_t *next)
  _requires(digit <= 15U)
  _ensures(return == ((_specint)value * 16 + (_specint)digit <= 18446744073709551615))
  _ensures((_specint)*next == (return ? (_specint)value * 16 + (_specint)digit : (_specint)value))
{
  if (value > UINT64_MAX / 16ULL) {
    *next = value;
    return false;
  }
  *next = value * 16ULL + (uint64_t)digit;
  return true;
}

#if !defined(C2PULSE)
#include <stdatomic.h>
#include "femu_server.h"
#include "femu_svc_same.h"

typedef struct {
  uint16_t status;
  const char *reason;
  const char *type;
  femu_slice_t body, tag;
  bool project_mismatch, client, stream;
  uint64_t stream_sent;
} femu_rc_reply_t;

typedef struct {
  femu_arena_t arena;
  femu_slice_t raw;
  femu_json_val_t root;
  uint64_t number, source, generation;
  femu_i128_t time;
  char timestamp[FEMU_RFC3339_MAX_BYTES];
  bool forced;
  atomic_bool warned[2000];
  _Atomic uint32_t extra_owners;
} femu_rc_version_t;

typedef struct femu_rc_store {
  uint64_t head;
  char id[33];
  femu_rc_version_t *versions[FEMU_RC_LIMIT];
} femu_rc_store_t;

femu_i128_t femu_rc_now(femu_server_t *srv);
bool femu_rc_is_client_preflight(const femu_server_t *srv, const femu_http1_req_t *req);
bool femu_rc_dispatch(femu_server_t *srv, const femu_http1_req_t *req, bool authorized, bool ui, femu_rc_reply_t *out);
/* Shared by the Remote Config and Emulator UI responders. */
bool femu_rc_accepts_gzip(const femu_http1_req_t *req);
bool femu_rc_wire(femu_arena_t *arena, const femu_http1_req_t *req, femu_rc_reply_t *reply, femu_http_header_t headers[5], size_t *count);
femu_rc_store_t *femu_rc_get_store(femu_server_t *srv, bool server);
bool femu_rc_save(femu_rc_store_t *dst[2], femu_server_t *srv);
bool femu_rc_copy(femu_rc_store_t *dst[2], femu_rc_store_t *const src[2]);
void femu_rc_clear(femu_rc_store_t *stores[2]);
void femu_rc_destroy(femu_server_t *srv);
void femu_rc_release(femu_rc_version_t *version);
femu_rc_version_t *femu_rc_find(femu_rc_store_t *store, uint64_t number);
void femu_rc_append(femu_rc_store_t *store, femu_rc_version_t *version);
const char *femu_rc_validate_fields(femu_rc_version_t *version, char *message, size_t size, char field[128]);
const char *femu_rc_validate(femu_rc_version_t *version, char *message, size_t size);
bool femu_rc_seed(femu_server_t *srv, femu_slice_t raw, char *err, size_t cap);
typedef struct {
  const femu_json_val_t *input, *signals;
  femu_slice_t instance;
  femu_arena_t *arena;
  femu_i128_t now;
} femu_rc_client_t;
bool femu_rc_evaluate(femu_slice_t expression, const femu_rc_client_t *client, bool *supported);
bool femu_rc_matches(femu_slice_t expression, const femu_json_val_t *signals, femu_slice_t instance, femu_arena_t *arena);

#include "femu_rc_json.h"
static inline rc_json_t *rc_get(rc_json_t *v, const char *key) {
  return femu_json_object_get(v, femu_slice_from_cstr(key));
}
static inline bool rc_eq(femu_slice_t s, const char *key) {
  femu_slice_t other = femu_slice_from_cstr(key);
  return femu_svc_same(s.ptr, s.len, other.ptr, other.len);
}
#define RC_FMT(s) (int)(s).len, (const char *)(s).ptr
#endif
#endif
