#define FEMU_SCALAR_SCANS 1
#include <assert.h>
#include "../../native/services/femu_auth.c"

uint8_t nondet_byte(void);
int64_t nondet_integer(void);
double nondet_number(void);
bool nondet_flag(void);

/* Check the actual service views where a JSON union, a borrowed header or a callback context crosses the PAL ownership boundary. */
void proof_auth_views(void) {
  uint8_t scenario = nondet_byte() % 4U;
  if (scenario == 0U) {
    bool present = nondet_flag(), provider = nondet_flag();
    femu_json_val_t value = {0}, items[2] = {{0}, {0}};
    value.kind = (femu_json_kind_t)(nondet_byte() % 8U);
    items[0].kind = (femu_json_kind_t)(nondet_byte() % 8U);
    items[1].kind = (femu_json_kind_t)(nondet_byte() % 8U);
    size_t count = nondet_byte() % 3U;
    uint8_t text = nondet_byte();
    bool truthy = true;
    switch (value.kind) {
      case FEMU_JSON_NULL: truthy = false; break;
      case FEMU_JSON_BOOL: truthy = value.u.bool_val = nondet_flag(); break;
      case FEMU_JSON_INT64: value.u.int64_val = nondet_integer(); truthy = value.u.int64_val != 0; break;
      case FEMU_JSON_DOUBLE: {
        double x = nondet_number();
        value.u.double_val = x;
        truthy = x < 0.0 || x > 0.0;
        break;
      }
      case FEMU_JSON_STRING:
        truthy = nondet_flag();
        value.u.str_val = (femu_slice_t){&text, truthy ? 1U : 0U};
        break;
      case FEMU_JSON_ARRAY: value.u.array_val.items = items; value.u.array_val.count = count; break;
      default: break;
    }
    const femu_json_val_t *field = present ? &value : NULL;
    assert(auth_json_has_non_null(field) == (present && value.kind != FEMU_JSON_NULL));
    assert(auth_blocking_truthy(field) == (present && truthy));
    /* The signed reader accepts null with a fallback. The numeric code reader requires a nonnegative 32-bit value. */
    bool digit = value.kind == FEMU_JSON_STRING && value.u.str_val.len == 1U && text >= '0' && text <= '9';
    bool integer = value.kind == FEMU_JSON_INT64;
    int64_t fallback = nondet_integer(), parsed = 0;
    bool accepts = !present || value.kind == FEMU_JSON_NULL || integer || digit;
    assert(auth_query_i64(field, fallback, &parsed) == accepts);
    assert(parsed == (present && integer ? value.u.int64_val : present && digit ? (int64_t)(text - '0') : fallback));
    bool valid_integer = integer && value.u.int64_val >= 0 && value.u.int64_val <= UINT32_MAX;
    uint32_t code = 0;
    bool code_ok = auth_totp_code(field, &code);
    assert(code_ok == (present && (digit || valid_integer)));
    if (code_ok) assert(code == (integer ? (uint32_t)value.u.int64_val : (uint32_t)(text - '0')));
    bool valid = value.kind == FEMU_JSON_ARRAY && (count == 0U || items[0].kind == FEMU_JSON_OBJECT) &&
                 (count < 2U || items[1].kind == FEMU_JSON_OBJECT);
    assert((auth_batch_array_refusal(field, provider) == NULL) == (!present || value.kind == FEMU_JSON_NULL || valid));
  } else if (scenario == 1U) {
    uint8_t a[2] = {nondet_byte(), nondet_byte()}, b[2] = {nondet_byte(), nondet_byte()};
    femu_slice_t left = {a, nondet_byte() % 3U}, right = {b, nondet_byte() % 3U};
    int order = left.len < right.len ? -1 : left.len > right.len ? 1 : 0;
    if (left.len == 2U && right.len == 2U && a[1] != b[1]) order = a[1] < b[1] ? -1 : 1;
    if (left.len > 0U && right.len > 0U && a[0] != b[0]) order = a[0] < b[0] ? -1 : 1;
    assert(cmp_auth_slices(&left, &right) == order);
    femu_slice_t selected = left;
    assert(!auth_first_owner(left, right, &selected));
    assert(selected.ptr == right.ptr && selected.len == right.len);
  } else if (scenario == 2U) {
    femu_http1_req_t request = {0};
    request.header_count = nondet_byte() % 3U;
    uint8_t names[2] = {nondet_byte(), nondet_byte()}, values[2] = {nondet_byte(), nondet_byte()};
    for (size_t i = 0; i < 2U; i++) {
      request.headers[i].name = (femu_slice_t){names + i, 1U};
      request.headers[i].value = (femu_slice_t){values + i, 1U};
    }
    bool first = request.header_count > 0U && (names[0] == 'x' || names[0] == 'X');
    bool second = request.header_count > 1U && (names[1] == 'x' || names[1] == 'X');
    femu_slice_t result = {0};
    assert(auth_header_present(&request, "x") == (first || second));
    assert(auth_header_value(&request, "x", &result) == (first || second));
    if (first || second) assert(result.len == 1U && result.ptr == values + (first ? 0U : 1U));
    else assert(result.len == 0U && result.ptr == NULL);
  } else {
    auth_user_rec_t user = {0};
    user.provider_count = nondet_byte() % 3U;
    uint8_t provider = nondet_byte(), subject = nondet_byte();
    uint8_t providers[2] = {nondet_byte(), nondet_byte()}, subjects[2] = {nondet_byte(), nondet_byte()};
    for (size_t i = 0; i < 2U; i++) {
      user.providers[i].provider_id = (femu_slice_t){providers + i, 1U};
      user.providers[i].raw_id = (femu_slice_t){subjects + i, 1U};
    }
    bool first = user.provider_count > 0U && providers[0] == provider && subjects[0] == subject;
    bool second = user.provider_count > 1U && providers[1] == provider && subjects[1] == subject;
    assert(user_has_idp_provider(&user, (femu_slice_t){&provider, 1U}, (femu_slice_t){&subject, 1U}) == (first || second));
  }
}
