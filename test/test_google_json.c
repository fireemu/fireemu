#include "femu_google_json.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

#define S(x) femu_slice_from_cstr(x)

void test_google_json(void) {
  char data[4096], expected[128];
  femu_google_buf_t b = {data, sizeof(data), 0};
  assert(femu_google_field(&b, S("writes")));
  assert(femu_google_index(&b, 0, false));
  assert(femu_google_field(&b, S("update.fields")));
  assert(femu_google_index(&b, SIZE_MAX, true));
  snprintf(expected, sizeof(expected), "writes[0].update.fields[%zu].value", SIZE_MAX);
  assert(b.len == strlen(expected) && !memcmp(data, expected, b.len));

  /* config_proto.rs:552 uses the literal map key. */
  b.len = 0;
  assert(femu_google_field(&b, S("config.labels")));
  assert(femu_google_map_key(&b, S("a.b")));
  assert(b.len == strlen("config.labels[a.b]") && !memcmp(data, "config.labels[a.b]", b.len));

  /* config_proto.rs:535,562,575,585,612, remote_config.rs:55,63,86, eventarc_strict.rs:1611, tasks_production.rs:608 and pubsub/rest.rs:59. */
  static const struct {
    int form;
    const char *path, *kind, *value, *text;
  } rows[] = {
    {FEMU_GOOGLE_QUERY, "", "", "x", "Invalid JSON payload received. Unknown name \"x\": Cannot bind query parameter. Field 'x' could not be found in request message."},
    {FEMU_GOOGLE_UNKNOWN, "remote_config", "", "\"a\\\"b\\n\"", "Invalid JSON payload received. Unknown name \"a\\\"b\\n\" at 'remote_config': Cannot find field."},
    {FEMU_GOOGLE_UNKNOWN, "", "", "\"x\"", "Invalid JSON payload received. Unknown name \"x\": Cannot find field."},
    {FEMU_GOOGLE_ROOT, "", "", "\"\"", "Invalid JSON payload received. Unknown name \"\": Root element must be a message."},
    {FEMU_GOOGLE_ONEOF, "", "data", "textData", "Invalid value (oneof), oneof field 'data' is already set. Cannot set 'textData'"},
    {FEMU_GOOGLE_ONEOF, "config", "policy", "x", "Invalid value at 'config' (oneof), oneof field 'policy' is already set. Cannot set 'x'"},
    {FEMU_GOOGLE_INVALID, "remote_config", "Map", "Cannot bind a list to map for field 'parameters'.", "Invalid value at 'remote_config' (Map), Cannot bind a list to map for field 'parameters'."},
    {FEMU_GOOGLE_INVALID, "config", "", "Starting a message with a scalar", "Invalid value at 'config', Starting a message with a scalar"},
    {FEMU_GOOGLE_INVALID, "config", "", "Proto field is repeated but value is not a list", "Invalid value at 'config', Proto field is repeated but value is not a list"},
  };
  for (size_t i = 0; i < sizeof(rows)/sizeof(rows[0]); i++) {
    size_t n = strlen(rows[i].text);
    for (size_t cap = 0; cap <= n; cap++) {
      b = (femu_google_buf_t){data, cap, 0};
      assert(femu_google_message(&b, rows[i].form, S(rows[i].path), S(rows[i].kind), S(rows[i].value)) == (cap == n));
      assert(b.len <= cap);
      if (cap == n) assert(b.len == n && !memcmp(data, rows[i].text, n));
    }
  }
  b = (femu_google_buf_t){data, 1, 1};
  assert(femu_google_echo(&b, S("")) && b.len == 1);
  b.len = 2;
  assert(!femu_google_echo(&b, S("x")) && b.len == 2);
  b = (femu_google_buf_t){data, sizeof(data), 0};
  assert(femu_google_quote(&b, FEMU_GOOGLE_JSON, S("a\"b\n")));
  femu_slice_t quoted = femu_slice_from_bytes((const uint8_t *)data, b.len);
  char result[512];
  femu_google_buf_t msg = {result, sizeof(result), 0};
  assert(femu_google_message(&msg, FEMU_GOOGLE_INVALID, S("remote_config.parameters[0].value.value_type"),
                             S("type.googleapis.com/google.firebase.remoteconfig.v1.RemoteConfigParameter.ParameterValueType"), quoted));
  const char *rc = "Invalid value at 'remote_config.parameters[0].value.value_type' (type.googleapis.com/google.firebase.remoteconfig.v1.RemoteConfigParameter.ParameterValueType), \"a\\\"b\\n\"";
  assert(msg.len == strlen(rc) && !memcmp(result, rc, msg.len));

  for (size_t cap = 0; cap <= strlen(rc) + 1; cap++) {
    memset(result, '!', sizeof(result));
    femu_google_format(result, cap, FEMU_GOOGLE_INVALID, "remote_config.parameters[0].value.value_type",
                       "type.googleapis.com/google.firebase.remoteconfig.v1.RemoteConfigParameter.ParameterValueType",
                       FEMU_GOOGLE_JSON, S("a\"b\n"));
    assert(result[cap] == '!');
    if (cap) assert(strlen(result) == cap - 1 && !memcmp(result, rc, cap - 1));
  }
  assert(femu_google_indexed(result, sizeof(result), "parameters", 2, true, "value_type") == strlen("parameters[2].value.value_type"));
  assert(!strcmp(result, "parameters[2].value.value_type"));
  assert(femu_google_indexed(result, sizeof(result), "events", 0, false, NULL) == 9);
  assert(!strcmp(result, "events[0]"));

  femu_slice_t nul = femu_slice_from_bytes((const uint8_t *)"a\0b", 3);
  for (int mode = FEMU_GOOGLE_BOUNDED; mode <= FEMU_GOOGLE_RAW; mode++) {
    femu_google_format(result, sizeof(result), FEMU_GOOGLE_INVALID, "x", NULL, mode, nul);
    assert(!strcmp(result, "Invalid value at 'x', \"a\""));
  }
  femu_google_format(result, sizeof(result), FEMU_GOOGLE_INVALID, "x", NULL, FEMU_GOOGLE_JSON, nul);
  assert(!strcmp(result, "Invalid value at 'x', \"a\\u0000b\""));
  femu_google_buf_t count = {NULL, SIZE_MAX - 1, 0};
  assert(femu_google_describe(&count, FEMU_GOOGLE_INVALID, S("x"), S(""), FEMU_GOOGLE_JSON, nul));
  assert(count.len == strlen(result));
  assert(!femu_google_indexed(result, 0, "x", 1, false, NULL));

  char long_key[1030];
  memset(long_key, 'x', sizeof(long_key));
  memcpy(long_key + 1022, "日本", 6);
  long_key[1028] = 0;
  const char *escaped = "\"\\u0000\\u001f \\\"\\\\\\b\\f\\n\\r\\t日\"";
  const char input[] = "\0\037 \"\\\b\f\n\r\t日";
  for (size_t cap = 0; cap <= 1030; cap++) {
    b = (femu_google_buf_t){data, cap, 0};
    assert(femu_google_quote(&b, FEMU_GOOGLE_JSON, femu_slice_from_bytes((const uint8_t *)input, sizeof(input)-1)) == (cap >= strlen(escaped)));
    if (cap >= strlen(escaped)) assert(b.len == strlen(escaped) && !memcmp(data, escaped, b.len));
    b.len = 0;
    assert(femu_google_quote(&b, FEMU_GOOGLE_BOUNDED, S(long_key)) == (cap >= 1027));
    if (cap >= 1027) assert(b.len == 1027 && data[0] == '"' && !memcmp(data+1, long_key, 1022) && !memcmp(data+1023, "...\"", 4));
  }
  for (size_t n = 1023; n <= 1025; n++) {
    memset(long_key, 'a', n);
    long_key[n] = 0;
    for (int mode = FEMU_GOOGLE_JSON; mode <= FEMU_GOOGLE_RAW; mode++) {
      b = (femu_google_buf_t){data, sizeof(data), 0};
      assert(femu_google_quote(&b, mode, S(long_key)));
      bool cut = mode == FEMU_GOOGLE_BOUNDED && n > 1024;
      assert(b.len == (cut ? 1029 : n+2) && data[0] == '"' && data[b.len-1] == '"');
      assert(!memcmp(data+1, long_key, cut ? 1024 : n));
      if (cut) assert(!memcmp(data+1025, "...", 3));
    }
  }
}
#undef S

#ifdef GOOGLE_JSON_STANDALONE
int main(void) { test_google_json(); }
#endif
