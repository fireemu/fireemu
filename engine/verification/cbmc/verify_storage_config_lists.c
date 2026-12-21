#include <assert.h>

#include "femu_storage_config.c"

_Bool nondet_bool(void);
uint8_t nondet_byte(void);
size_t nondet_size(void);

/* Each list has a separate one-byte entry. A missing settings object exposes no list and selects the default suffix. */
void proof_storage_config_lists(void) {
  femu_storage_settings_t settings;
  uint8_t first = nondet_byte(), second = nondet_byte(), third = nondet_byte(), target = nondet_byte();
  femu_slice_t names[] = {{&first, 1U}, {&second, 1U}, {&third, 1U}};
  femu_slice_t query = {&target, 1U};
  settings.buckets = (femu_storage_names_t){&names[0], 1U};
  settings.public_buckets = (femu_storage_names_t){&names[1], 1U};
  settings.signed_url_key_paths = (femu_storage_names_t){&names[2], 1U};
  settings.default_buckets = (femu_storage_default_buckets_t)(nondet_byte() % 3U);
  bool present = nondet_bool(), strict = nondet_bool();
  const femu_storage_settings_t *s = present ? &settings : NULL;
  assert(femu_storage_settings_lists(s, FEMU_STORAGE_LIST_BUCKETS, query) == (present && first == target));
  assert(femu_storage_settings_lists(s, FEMU_STORAGE_LIST_PUBLIC_BUCKETS, query) == (present && second == target));
  assert(femu_storage_settings_lists(s, FEMU_STORAGE_LIST_KEY_PATHS, query) == (present && third == target));
  assert(femu_storage_settings_default_buckets(s) == (present ? settings.default_buckets : FEMU_STORAGE_DEFAULT_BUCKETS_BOTH));
  const char *suffix = femu_storage_default_suffix(strict, s);
  bool app = present && strict && settings.default_buckets == FEMU_STORAGE_DEFAULT_BUCKETS_FIREBASESTORAGE_APP;
  assert(strcmp(suffix, app ? "firebasestorage.app" : "appspot.com") == 0);

  /* A wildcard anywhere in a rule takes precedence over an exact origin, even when the literal query is a star. */
  femu_storage_names_t origins = {names, 2U};
  bool wildcard = nondet_bool();
  uint32_t match = sc_names_have(&origins, query, wildcard, false);
  if (wildcard && (first == '*' || second == '*')) {
    assert(match == SC_STAR);
  } else {
    assert(match == (first == target || second == target ? SC_MATCH : SC_MISS));
  }

  femu_storage_bucket_cors_t rules[] = {{names[0], NULL, 0U}, {names[1], NULL, 0U}};
  settings.cors = rules;
  settings.cors_count = nondet_byte() % 3U;
  const femu_storage_bucket_cors_t *actual = femu_storage_settings_cors(s, query);
  if (present && settings.cors_count > 0U && first == target) {
    assert(actual == &rules[0]);
  } else if (present && settings.cors_count == 2U && second == target) {
    assert(actual == &rules[1]);
  } else {
    assert(actual == NULL);
  }

  femu_storage_cors_headers_t headers;
  size_t count = nondet_size();
  headers.count = count;
  sc_out(&headers, "x", query);
  if (count < FEMU_STORAGE_CORS_MAX_HEADERS) {
    assert(headers.count == count + 1U);
    assert(headers.name[count].len == 1U && headers.name[count].ptr[0] == 'x');
    assert(headers.value[count].len == 1U && headers.value[count].ptr == &target);
  } else {
    assert(headers.count == count);
  }
}

/* Count separators independently, then rebuild the trimmed interval from the segments, including interior empty ones. */
void proof_storage_config_segments(void) {
  uint8_t text[5] = {nondet_byte(), nondet_byte(), nondet_byte(), nondet_byte(), nondet_byte()};
  size_t len = nondet_byte() % 6U;
  bool pop = nondet_bool();
  sr_segments_t segments;
  sr_split(femu_slice_from_bytes(text, len), pop, &segments);
  size_t first = 0U, last = len;
  while (first < len && text[first] == '/') first++;
  while (pop && last > first && text[last - 1U] == '/') last--;
  size_t expected = pop && first == last ? 0U : 1U;
  for (size_t i = first; i < last; i++) expected += text[i] == '/';
  assert(segments.count == expected);
  size_t at = first;
  for (size_t i = 0U; i < segments.count; i++) {
    assert(at <= last);
    assert(segments.seg[i].ptr == text + at && segments.seg[i].len <= last - at);
    for (size_t k = 0U; k < segments.seg[i].len; k++) assert(segments.seg[i].ptr[k] != '/');
    assert(sr_seg(&segments, i, "b") == (segments.seg[i].len == 1U && text[at] == 'b'));
    at += segments.seg[i].len;
    if (i + 1U < segments.count) {
      assert(at < last && text[at] == '/');
      at++;
    }
  }
  assert(at == last);
  assert(!sr_seg(&segments, segments.count, "b"));
}
