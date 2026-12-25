#include <assert.h>
#include "../../native/services/femu_services.c"

bool nondet_bool(void);
uint8_t nondet_uint8(void);
uint64_t nondet_uint64(void);
int64_t nondet_int64(void);

void proof_fs_service_boundaries(void) {
  femu_services_t svc;
  bool known = nondet_bool();
  femu_i128_t previous = {nondet_int64(), nondet_uint64()};
  femu_i128_t now = {nondet_int64(), nondet_uint64()};
  svc.has_fs_created_ns = known;
  svc.fs_created_ns = previous;
  fs_note_request_time(&svc.has_fs_created_ns, &svc.fs_created_ns, now);
  bool earlier = now.hi < previous.hi || (now.hi == previous.hi && now.lo < previous.lo);
  femu_i128_t expected = known && !earlier ? previous : now;
  assert(svc.has_fs_created_ns);
  assert(svc.fs_created_ns.hi == expected.hi && svc.fs_created_ns.lo == expected.lo);

  /* A snapshot read observes the later of its request and any committed floor. */
  femu_i128_t read = fs_timeline_now(known, previous, now);
  femu_i128_t latest = known && earlier ? previous : now;
  assert(read.hi == latest.hi && read.lo == latest.lo);

  /* These are the only distinctions observed in the choice of a message. */
  bool present = nondet_bool();
  bool strict = nondet_bool();
  bool invalid = nondet_bool();
  bool same = nondet_bool();
  femu_svc_err_t error = invalid ? FEMU_SVC_ERR_INVALID_ARGUMENT : FEMU_SVC_ERR_NOT_FOUND;
  svc.profile.kind = strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR;
  svc.fs_err_detail_code = same ? error : FEMU_SVC_ERR_OOM;
  svc.fs_err_detail = nondet_bool() ? "recorded" : NULL;
  s_fs_map_detail = nondet_bool() ? "map" : NULL;
  s_fs_decode_detail = nondet_bool() ? "decode" : NULL;
  const char *generic = "generic";
  const char *message = generic;
  if (present && invalid && strict && s_fs_decode_detail != NULL) message = s_fs_decode_detail;
  if (present && invalid && s_fs_map_detail != NULL) message = s_fs_map_detail;
  if (present && same && svc.fs_err_detail != NULL) message = svc.fs_err_detail;
  assert(fs_err_text(present ? &svc : NULL, error, generic) == message);

  /* Compare raw slices with arbitrary contents, including embedded zeroes and proper prefixes. */
  uint8_t left[3] = {nondet_uint8(), nondet_uint8(), nondet_uint8()};
  uint8_t right[3] = {nondet_uint8(), nondet_uint8(), nondet_uint8()};
  femu_slice_t a = {left, nondet_uint8() % 4U};
  femu_slice_t b = {right, nondet_uint8() % 4U};
  int order = a.len < b.len ? -1 : a.len > b.len ? 1 : 0;
  for (size_t i = 3U; i > 0U; --i) {
    if (i <= a.len && i <= b.len && left[i - 1U] != right[i - 1U]) {
      order = left[i - 1U] < right[i - 1U] ? -1 : 1;
    }
  }
  assert(fs_slice_qsort_cmp(&a, &b) == order);

  /* A double is a NaN when its signless representation exceeds positive infinity. */
  uint64_t x = nondet_uint64(), y = nondet_uint64();
  femu_value_t ax = {.kind = FEMU_VAL_DOUBLE};
  femu_value_t by = {.kind = FEMU_VAL_DOUBLE};
  memcpy(&ax.u.double_val, &x, sizeof(x));
  memcpy(&by.u.double_val, &y, sizeof(y));
  bool x_nan = (x & 0x7fffffffffffffffULL) > 0x7ff0000000000000ULL;
  bool y_nan = (y & 0x7fffffffffffffffULL) > 0x7ff0000000000000ULL;
  assert(femu_fs_stored_equal(&ax, &by) == (x == y || (x_nan && y_nan)));
}
