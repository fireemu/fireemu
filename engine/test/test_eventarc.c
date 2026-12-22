#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_arena.h"
#include "femu_crypto.h"
#include "femu_eventarc.h"
#include "femu_eventarc_channels.h"
#include "femu_eventarc_ordered.h"
#include "femu_eventarc_strict.h"

static void test_routes_and_registry(void) {
  FILE *cases = fopen("verification/pict/eventarc-boundaries.tsv", "r");
  char line[160], prefix[16], path[24], leaf[16], end[16];
  assert(cases && fgets(line, sizeof(line), cases));
  unsigned rows = 0;
  while (fgets(line, sizeof(line), cases)) {
    assert(sscanf(line, "%15s %23s %15s %15s", prefix, path, leaf, end) == 4);
    char project[129], target[280];
    size_t length = !strcmp(path, "NoProject") ? 0U : !strcmp(path, "MaxProject") ? 127U : !strcmp(path, "LongProject") ? 128U : 1U;
    memset(project, 'p', length);
    project[length] = 0;
    const char *head = !strcmp(prefix, "Slash") ? "/" : !strcmp(prefix, "Double") ? "//" : !strcmp(prefix, "Version") ? "/v1/" : "";
    const char *location = !strcmp(path, "NoLocation") ? "" : "us-east1";
    const char *channel = !strcmp(path, "NoChannel") ? "" : !strcmp(path, "ExtraSegment") ? "c/d" : "c";
    int written = snprintf(target, sizeof(target), "%sprojects/%s/locations/%s/channels/%s:publishEvents", head, project, location, channel);
    assert(written > 0 && (size_t)written < sizeof(target));
    bool valid = !strcmp(path, "Valid") || !strcmp(path, "MaxProject");
    bool emulator = valid && strcmp(prefix, "Version");
    femu_ea_route_t route;
    assert(femu_ea_route_emulator(target, &route) == emulator);
    if (emulator) assert(route.kind == FEMU_EA_ROUTE_PUBLISH && !strcmp(route.project, project));
    bool strict = valid && (!strcmp(prefix, "Slash") || !strcmp(prefix, "Version"));
    femu_ea_strict_route_t strict_route;
    assert(femu_ea_strict_route("POST", target, &strict_route) == strict);
    if (strict) assert(strict_route.kind == FEMU_EA_STRICT_ROUTE_PUBLISH && !strcmp(strict_route.project, project));

    const char *token = !strcmp(leaf, "Null") ? "null" : !strcmp(leaf, "False") ? "false" : !strcmp(leaf, "Escaped") ? "\"a\\\"b\\\\\"" :
                        !strcmp(leaf, "Number") ? "-8.25e+2" : !strcmp(leaf, "Incomplete") ? "\"a\\\"" : "tru";
    const char *tail = !strcmp(end, "Space") ? " \t\r\n" : !strcmp(end, "Extra") ? " x" : "";
    char input[64];
    written = snprintf(input, sizeof(input), " \t%s%s", token, tail);
    assert(written > 0 && (size_t)written < sizeof(input));
    femu_arena_t arena;
    femu_json_val_t value;
    assert(femu_arena_init(&arena, 1024U));
    femu_ea_ordered_diag_t diag = femu_ea_ordered_parse(femu_slice_from_cstr(input), &arena, &value);
    femu_ea_ordered_error_t expected = !strcmp(leaf, "Incomplete") ? EA_STRING : !strcmp(leaf, "BadLiteral") ? EA_TOKEN :
                                       !strcmp(end, "Extra") ? EA_TRAILING : EA_OK;
    assert(diag.kind == expected);
    if (expected != EA_OK) {
      char message[FEMU_SERDE_MESSAGE_SIZE];
      femu_ea_ordered_render(&diag, message);
      const char *expected_message = expected == EA_STRING ? "unterminated string" :
                                     expected == EA_TOKEN ? "unexpected token" : "unexpected trailing characters";
      assert(!strcmp(message, expected_message));
    }
    if (expected == EA_OK && !strcmp(leaf, "Escaped")) {
      assert(value.kind == FEMU_JSON_STRING && value.u.str_val.len == 4U && !memcmp(value.u.str_val.ptr, "a\"b\\", 4U));
    }
    femu_arena_destroy(&arena);
    rows++;
  }
  assert(rows && feof(cases));
  fclose(cases);

  FILE *budgets = fopen("verification/pict/eventarc-budget.tsv", "r");
  char state[16], occupied[16], fields[16];
  assert(budgets && fgets(line, sizeof(line), budgets));
  unsigned tested = 0;
  while (fgets(line, sizeof(line), budgets)) {
    assert(sscanf(line, "%15s %15s %15s", state, occupied, fields) == 3);
    size_t used = !strcmp(occupied, "Zero") ? 0U : !strcmp(occupied, "Partial") ? 15U : !strcmp(occupied, "Full") ? 50U : 51U;
    size_t entries = !strcmp(state, "Below") ? 2U : !strcmp(state, "At") ? 3U : 4U;
    size_t room = used < 50U ? 50U - used : 0U;
    bool wraps = !strcmp(fields, "Wrapped");
    size_t cost = !strcmp(fields, "Empty") ? 0U : !strcmp(fields, "Fits") ? 7U : !strcmp(fields, "Exact") ? room : room + 1U;
    size_t parts[7] = {cost / 7U, cost / 7U, cost / 7U, cost / 7U, cost / 7U, cost / 7U, cost / 7U + cost % 7U};
    if (wraps) {
      parts[0] = SIZE_MAX;
      parts[1] = 1U;
    }
    size_t charge = SIZE_MAX;
    bool accept = !wraps && entries < 3U && used + cost <= 50U;
    bool fits = femu_ea_registry_charge(parts, 7U, 50U, &charge);
    assert(fits == (!wraps && cost <= 50U));
    assert(charge == (fits ? cost : 0U));
    assert((fits && femu_ea_registry_admits(entries, 3U, charge, 50U, used)) == accept);
    tested++;
  }
  assert(tested && feof(budgets));
  fclose(budgets);

  for (unsigned ch = 0U; ch <= 255U; ch++) {
    for (size_t at = 0U; at < 3U; at++) {
      char input[] = "abc";
      input[at] = (char)ch;
      char expected[11] = {'"'};
      size_t offset = 1U;
      memcpy(expected + offset, input, at);
      offset += at;
      switch (ch) {
        case '"': case '\\': expected[offset++] = '\\'; expected[offset++] = (char)ch; break;
        case '\b': case '\f': case '\n': case '\r': case '\t':
          expected[offset++] = '\\';
          expected[offset++] = ch == '\b' ? 'b' : ch == '\f' ? 'f' : ch == '\n' ? 'n' : ch == '\r' ? 'r' : 't';
          break;
        default:
          if (ch < 32U) {
            assert(snprintf(expected + offset, sizeof(expected) - offset, "\\u%04x", ch) == 6);
            offset += 6U;
          } else expected[offset++] = (char)ch;
      }
      memcpy(expected + offset, input + at + 1U, 2U - at);
      offset += 2U - at;
      expected[offset++] = '"';
      femu_ea_buf_t escaped;
      femu_ea_buf_init(&escaped, 1U);
      femu_ea_buf_put_json_str(&escaped, input, 3U);
      assert(!escaped.oom && escaped.len == offset && !memcmp(escaped.buf, expected, offset + 1U));
      femu_ea_buf_free(&escaped);
    }
  }

  FILE *lookups = fopen("verification/pict/eventarc-lookup.tsv", "r");
  assert(lookups && fgets(line, sizeof(line), lookups));
  unsigned looked_up = 0;
  while (fgets(line, sizeof(line), lookups)) {
    char cardinality[16], shape[2][16];
    assert(sscanf(line, "%15s %15s %15s", cardinality, shape[0], shape[1]) == 3);
    size_t count = !strcmp(cardinality, "Zero") ? 0U : !strcmp(cardinality, "One") ? 1U : 2U;
    femu_ea_reg_entry_t records[2] = {{0}};
    femu_ea_kv_t attrs[2] = {{0}};
    femu_ea_channel_store_t *store = femu_ea_channel_store_create();
    assert(store);
    bool declared = false;
    size_t first_match = 2U;
    for (size_t i = 0U; i < count; i++) {
      bool exact = !strcmp(shape[i], "Exact"), embedded = !strcmp(shape[i], "Embedded");
      char *key = exact ? "ch" : embedded ? "ch\0x" : !strcmp(shape[i], "Other") ? "cx" : "chan";
      attrs[i] = (femu_ea_kv_t){.key = key, .key_len = embedded ? 4U : strlen(key), .val = i ? "b" : "a", .val_len = 1U};
      records[i].match_channel = key;
      assert(femu_ea_channels_declare(store, key, i + 1U));
      if (exact || embedded) declared = true;
      if (exact && first_match == 2U) first_match = i;
    }
    femu_ea_registry_t names = {.entries = records, .count = count};
    assert(femu_ea_registry_declares_channel(&names, "ch") == declared);
    femu_ea_lookup_t lookup = femu_ea_channels_lookup(store, "ch", 3U);
    assert(lookup.kind == (declared ? FEMU_EA_LOOKUP_READY : FEMU_EA_LOOKUP_ABSENT));
    femu_ea_channel_store_destroy(store);

    femu_ea_kv_t filter = {.key = "ch", .key_len = 2U, .val_len = 1U};
    femu_ea_reg_entry_t entry = {.match_channel = "google", .event_type = "test", .function_name = "fn", .filters = &filter, .filter_count = 1U};
    femu_ea_registry_t registry = {.entries = &entry, .count = 1U};
    for (size_t i = 0U; i < 2U; i++) {
      filter.val = i ? "b" : "a";
      const char **matches = NULL;
      size_t matched = 0U;
      assert(femu_ea_registry_match(&registry, "google", "test", 4U, attrs, count, 1U, &matches, NULL, &matched, NULL));
      assert(matched == (i == first_match ? 1U : 0U));
      if (matched) assert(matches && !strcmp(matches[0], "fn"));
      free(matches);
    }
    looked_up++;
  }
  assert(looked_up && feof(lookups));
  fclose(lookups);

  femu_ea_route_t r;
  assert(femu_ea_route_emulator("/google/getTriggers", &r) && r.kind == FEMU_EA_ROUTE_GET_TRIGGERS);
  assert(femu_ea_route_emulator("/google/publishEvents", &r) && r.kind == FEMU_EA_ROUTE_PUBLISH &&
         strcmp(r.channel, "google") == 0);
  assert(femu_ea_route_emulator("/projects/p1/locations/us-central1/channels/c1:publishEvents", &r) &&
         r.kind == FEMU_EA_ROUTE_PUBLISH && strcmp(r.project, "p1") == 0 &&
         strcmp(r.channel, "projects/p1/locations/us-central1/channels/c1") == 0);
  assert(femu_ea_route_emulator("/emulator/v1/projects/p1/triggers/t1", &r) && r.kind == FEMU_EA_ROUTE_REGISTER);
  assert(femu_ea_route_emulator("/emulator/v1/remove/projects/p1/triggers/t1", &r) && r.kind == FEMU_EA_ROUTE_REMOVE);
  assert(!femu_ea_route_emulator("/unknown", &r));

  femu_ea_registry_t reg;
  femu_ea_registry_init(&reg, 0U, 0U);
  assert(reg.max_count == FEMU_EA_MAX_REGISTERED_TRIGGERS && reg.max_bytes == FEMU_EA_MAX_REGISTERED_TRIGGER_BYTES);
  assert(!reg.entries && !reg.cap && !reg.count && !reg.retained_bytes);
  femu_ea_registry_destroy(&reg);
  femu_ea_registry_init(&reg, 16U, 65536U);
  assert(reg.max_count == 16U && reg.max_bytes == 65536U);
  femu_ea_parsed_trigger_t parsed;
  char err[256];
  const char *body = "{\"eventTrigger\":{\"eventType\":\"com.ex.ev\",\"channel\":\"projects/${PROJECT_ID}/locations/us-central1/channels/ch1\",\"eventFilters\":{\"region\":\"emea\"}}}";
  assert(femu_ea_parse_trigger("demo-p", "us-central1-fn1-0", (const uint8_t *)body, strlen(body),
                               &parsed, err, sizeof(err)));
  assert(femu_ea_registry_register_parsed(&reg, "demo-p", "us-central1-fn1-0", &parsed, "fn1", err, sizeof(err)));
  assert(femu_ea_registry_declares_channel(&reg, "projects/demo-p/locations/us-central1/channels/ch1"));

  femu_ea_kv_t attrs[1] = {{"region", 6U, "emea", 4U}};
  const char **fns = NULL;
  size_t fcount = 0U;
  bool lim = false;
  assert(femu_ea_registry_match(&reg, "projects/demo-p/locations/us-central1/channels/ch1", "com.ex.ev", 9U,
                                attrs, 1U, 10U, &fns, NULL, &fcount, &lim));
  assert(fcount == 1U && strcmp(fns[0], "fn1") == 0);
  free(fns);

  /* Embedded NUL in event_type must not truncate and match "com.ex.ev". */
  const char nul_et[12] = "com.ex.ev\0x";
  assert(femu_ea_registry_match(&reg, "projects/demo-p/locations/us-central1/channels/ch1", nul_et, 11U,
                                attrs, 1U, 10U, &fns, NULL, &fcount, &lim));
  assert(fcount == 0U && fns == NULL);

  char *json = NULL;
  size_t jlen = 0U;
  assert(femu_ea_registry_as_json(&reg, &json, &jlen) && strstr(json, "com.ex.ev-") != NULL);
  free(json);

  assert(femu_ea_parse_trigger("demo-p", "us-central1-fn1-0", (const uint8_t *)body, strlen(body),
                               &parsed, err, sizeof(err)));
  assert(femu_ea_registry_remove_parsed(&reg, "demo-p", "us-central1-fn1-0", &parsed, err, sizeof(err)));
  femu_ea_parsed_trigger_free(&parsed);
  assert(!femu_ea_registry_declares_channel(&reg, "projects/demo-p/locations/us-central1/channels/ch1"));

  /* Lossless JSON value equality in remove_parsed: 1.0 == 1e0, 1 != 1.0, unicode key, dup key last-wins, u64 precision. */
  const char *reg_num =
      "{\"eventTrigger\":{\"eventType\":\"com.ex.num\",\"channel\":\"projects/${PROJECT_ID}/locations/us-central1/channels/ch2\","
      "\"f\":1.0,\"i\":1,\"big\":9223372036854775808}}";
  assert(femu_ea_parse_trigger("demo-p", "t-num", (const uint8_t *)reg_num, strlen(reg_num), &parsed, err, sizeof(err)));
  assert(femu_ea_registry_register_parsed(&reg, "demo-p", "t-num", &parsed, "fn_num", err, sizeof(err)));

  const char *diff_int_float =
      "{\"eventTrigger\":{\"eventType\":\"com.ex.num\",\"channel\":\"projects/${PROJECT_ID}/locations/us-central1/channels/ch2\","
      "\"f\":1,\"i\":1,\"big\":9223372036854775808}}";
  assert(femu_ea_parse_trigger("demo-p", "t-num", (const uint8_t *)diff_int_float, strlen(diff_int_float), &parsed, err, sizeof(err)));
  assert(!femu_ea_registry_remove_parsed(&reg, "demo-p", "t-num", &parsed, err, sizeof(err)));
  femu_ea_parsed_trigger_free(&parsed);

  const char *diff_u64 =
      "{\"eventTrigger\":{\"eventType\":\"com.ex.num\",\"channel\":\"projects/${PROJECT_ID}/locations/us-central1/channels/ch2\","
      "\"f\":1.0,\"i\":1,\"big\":9223372036854775809}}";
  assert(femu_ea_parse_trigger("demo-p", "t-num", (const uint8_t *)diff_u64, strlen(diff_u64), &parsed, err, sizeof(err)));
  assert(!femu_ea_registry_remove_parsed(&reg, "demo-p", "t-num", &parsed, err, sizeof(err)));
  femu_ea_parsed_trigger_free(&parsed);

  const char *equiv_rm =
      "{\"event\\u0054rigger\":{\"big\":9223372036854775808,\"i\":99,\"i\":1,\"f\":1e0,"
      "\"channel\":\"projects/${PROJECT_ID}/locations/us-central1/channels/ch2\",\"eventType\":\"com.ex.num\"}}";
  assert(femu_ea_parse_trigger("demo-p", "t-num", (const uint8_t *)equiv_rm, strlen(equiv_rm), &parsed, err, sizeof(err)));
  assert(femu_ea_registry_remove_parsed(&reg, "demo-p", "t-num", &parsed, err, sizeof(err)));
  femu_ea_parsed_trigger_free(&parsed);

  const char *adjacent = "{\"eventTrigger\":{\"eventType\":\"${PROJECT_ID}${PROJECT_ID}${PROJECT_\"}}";
  assert(femu_ea_parse_trigger("abc", "adjacent", (const uint8_t *)adjacent, strlen(adjacent), &parsed, err, sizeof(err)));
  assert(!strcmp(parsed.event_type, "abcabc${PROJECT_"));
  femu_ea_parsed_trigger_free(&parsed);
  const char *literal = "{\"eventTrigger\":{\"eventType\":\"literal\"}}";
  assert(femu_ea_parse_trigger("abc", "literal", (const uint8_t *)literal, strlen(literal), &parsed, err, sizeof(err)));
  assert(!strcmp(parsed.event_type, "literal"));
  femu_ea_parsed_trigger_free(&parsed);
  char longest[FEMU_EA_MAX_PROJECT_ID_BYTES + 1U];
  memset(longest, 'x', sizeof(longest) - 1U);
  longest[sizeof(longest) - 1U] = 0;
  const char marker[] = "${PROJECT_ID}";
  size_t markers = FEMU_EA_MAX_TRIGGER_DEFINITION_BYTES / FEMU_EA_MAX_PROJECT_ID_BYTES + 1U;
  size_t raw = markers * (sizeof(marker) - 1U);
  uint8_t *large = malloc(raw);
  assert(large && raw < FEMU_EA_MAX_TRIGGER_DEFINITION_BYTES);
  for (size_t i = 0U; i < raw; i += sizeof(marker) - 1U) memcpy(large + i, marker, sizeof(marker) - 1U);
  assert(!femu_ea_parse_trigger(longest, "large", large, raw, &parsed, err, sizeof(err)));
  assert(strstr(err, "too large"));
  free(large);

  /* Distinct declarations sharing a channel must not produce duplicate list entries. */
  assert(!femu_ea_parse_trigger("", "empty", (const uint8_t *)body, strlen(body), &parsed, err, sizeof(err)));
  assert(!femu_ea_parse_trigger("demo-p", "bad", (const uint8_t *)"{", 1U, &parsed, err, sizeof(err)));
  assert(strstr(err, "not JSON"));
  for (size_t i = 0U; i < 3U; i++) {
    const char *entry = i == 1U ? body : reg_num;
    const char *id = i == 0U ? "z" : i == 1U ? "a" : "b";
    assert(femu_ea_parse_trigger("demo-p", id, (const uint8_t *)entry, strlen(entry), &parsed, err, sizeof(err)));
    assert(femu_ea_registry_register_parsed(&reg, "demo-p", id, &parsed, id, err, sizeof(err)));
  }
  char **names;
  size_t count;
  assert(femu_ea_registry_declared_channels_in(&reg, "demo-p", "-", &names, &count));
  assert(count == 2U && strstr(names[0], "/channels/ch1") && strstr(names[1], "/channels/ch2"));
  for (size_t i = 0U; i < count; i++) free(names[i]);
  free(names);
  assert(femu_ea_registry_declared_channels_in(&reg, "demo-p", "us-east1", &names, &count));
  assert(!count && !names);
  femu_ea_registry_clear(&reg);
  assert(!reg.count && !reg.retained_bytes);
  femu_ea_registry_destroy(&reg);
  assert(!reg.entries && !reg.cap);

  femu_ea_buf_t buffer;
  femu_ea_buf_init(&buffer, 1U);
  femu_ea_buf_put_json_str(&buffer, "\\\"\n\0", 4U);
  assert(!buffer.oom && buffer.len == strlen(buffer.buf) && !strcmp(buffer.buf, "\"\\\\\\\"\\n\\u0000\""));
  femu_ea_buf_free(&buffer);

  femu_arena_t arena;
  femu_json_val_t value;
  femu_ea_published_event_t ev;
  bool oom;
  assert(femu_arena_init(&arena, 1024U));
  assert(femu_json_parse_preserve_number_kinds(femu_slice_from_cstr("{\"type\":false}"), &arena, &value) == FEMU_JSON_OK);
  assert(femu_ea_missing_type(&value));
  assert(!femu_ea_accept_verbatim(&value, &ev, &oom, err, sizeof(err)) && !oom && strstr(err, "'type'"));
  const char *proto = "{\"type\":\"evt\",\"id\":\"msg\",\"source\":\"src\",\"specVersion\":\"1.0\",\"textData\":\"[1,true]\","
                      "\"attributes\":{\"region\":{\"ceString\":\"west\"},\"subject\":{\"ceString\":\"example\"}}}";
  assert(femu_json_parse_preserve_number_kinds(femu_slice_from_cstr(proto), &arena, &value) == FEMU_JSON_OK);
  assert(!femu_ea_missing_type(&value));
  assert(femu_ea_accept_verbatim(&value, &ev, &oom, err, sizeof(err)));
  assert(!oom && !strcmp(ev.event_type, "evt") && ev.attr_count >= 2U && strstr(ev.event_json, "textData"));
  femu_ea_published_event_free(&ev);
  assert(!femu_ea_convert(&value, false, &ev, &oom, err, sizeof(err)) && !oom && strstr(err, "time attribute"));
  assert(femu_ea_convert(&value, true, &ev, &oom, err, sizeof(err)));
  assert(!oom && !strcmp(ev.raw_data, "[1,true]") && strstr(ev.event_json, "example"));
  femu_ea_published_event_free(&ev);
  femu_arena_destroy(&arena);
}

static void test_channels_and_tokens(void) {
  femu_ea_channel_store_t *s = femu_ea_channel_store_create();
  assert(s != NULL);
  femu_ea_channel_store_set_timing(s, (femu_ea_timing_t){1000ULL, 1000ULL});
  const char *ch = "projects/demo-p/locations/us-central1/channels/ch1";
  char op[512];
  assert(femu_ea_channels_create(s, ch, 10000ULL, op, sizeof(op)) == FEMU_EA_CHANGE_DONE);
  assert(femu_ea_channels_create(s, ch, 10000ULL, op, sizeof(op)) == FEMU_EA_CHANGE_CONFLICT);

  femu_ea_lookup_t lk = femu_ea_channels_lookup(s, ch, 10500ULL);
  assert(lk.kind == FEMU_EA_LOOKUP_CREATING && !lk.view.active && lk.view.pubsub_topic[0] == '\0');
  lk = femu_ea_channels_lookup(s, ch, 11000ULL);
  assert(lk.kind == FEMU_EA_LOOKUP_READY && lk.view.active && lk.view.pubsub_topic[0] != '\0');

  assert(strlen(lk.view.uid) == 36U && lk.view.uid[14] == '4' && strchr("89ab", lk.view.uid[19]));
  const char *topic = "projects/demo-p/topics/eventarc-channel-us-central1-ch1-";
  assert(strstr(lk.view.pubsub_topic, topic) == lk.view.pubsub_topic);
  assert(strlen(lk.view.pubsub_topic) == strlen(topic) + 3U && strspn(lk.view.pubsub_topic + strlen(topic), "0123456789") == 3U);
  const char *suffix = strrchr(op, '-');
  assert(suffix && strlen(suffix + 1U) == 8U && strspn(suffix + 1U, "0123456789abcdef") == 8U);
  femu_ea_buf_t operation;
  femu_ea_buf_init(&operation, 1U);
  assert(strstr(op, "projects/demo-p/locations/us-central1/operations/operation-") == op);
  assert(femu_ea_channels_operation_pretty(s, op, 11000ULL, &operation));
  assert(!operation.oom && strstr(operation.buf, "\"done\": true") && strstr(operation.buf, lk.view.uid));
  femu_ea_buf_free(&operation);

  assert(femu_ea_project_number("") == 839346656037ULL);
  assert(femu_ea_project_number("demo-p") == 890041632451ULL);
  assert(femu_ea_project_number("x\0ignored") == 788346347271ULL);
  assert(femu_ea_project_number("\x80\xff") == 350969623264ULL);
  femu_ea_position_t pos = {"us-central1", femu_ea_project_number("demo-p"), "ch1", ""};
  snprintf(pos.uid, sizeof(pos.uid), "%s", lk.view.uid);
  char tok[1024];
  assert(femu_ea_position_encode(&pos, tok, sizeof(tok)));
  femu_ea_position_t parsed;
  assert(femu_ea_position_parse(tok, &parsed));
  assert(strcmp(parsed.location, "us-central1") == 0 && strcmp(parsed.id, "ch1") == 0 &&
         strcmp(parsed.uid, lk.view.uid) == 0 && parsed.project_number == pos.project_number);

  FILE *positions = fopen("verification/pict/eventarc-position.tsv", "r");
  char line[128], id[20], capacity[16], change[24];
  assert(positions && fgets(line, sizeof(line), positions));
  unsigned cases = 0;
  while (fgets(line, sizeof(line), positions)) {
    assert(sscanf(line, "%19s %15s %23s", id, capacity, change) == 3);
    femu_ea_position_t sample = pos;
    size_t length = !strcmp(id, "Empty") ? 0U : !strcmp(id, "One") ? 1U : !strcmp(id, "Two") ? 2U :
                    !strcmp(id, "JustBelow128") ? 127U : !strcmp(id, "Exactly128") ? 128U : sizeof(sample.id) - 1U;
    memset(sample.id, 'x', length);
    sample.id[length] = 0;
    char original[2048], encoded[2048];
    assert(femu_ea_position_encode(&sample, original, sizeof(original)));
    size_t width = strlen(original);
    assert(width > 9U && width + 4U < sizeof(original));
    size_t cap = !strcmp(capacity, "Zero") ? 0U : !strcmp(capacity, "Short") ? width :
                 !strcmp(capacity, "Exact") ? width + 1U : sizeof(encoded);
    memset(encoded, 1, sizeof(encoded));
    assert(femu_ea_position_encode(&sample, encoded, cap) == (cap > width));
    size_t copied = cap > width ? width + 1U : cap > 0U ? cap - 1U : 0U;
    assert(!memcmp(encoded, original, copied) && encoded[copied] == 1);
    if (!strcmp(change, "Padded")) memcpy(original + width, "===", 4U);
    if (!strcmp(change, "InvalidAlphabet")) original[0] = '!';
    if (!strcmp(change, "BadChecksum")) original[width - 6U] = original[width - 6U] == 'A' ? 'B' : 'A';
    bool valid = !strcmp(change, "Padded") || !strcmp(change, "Valid");
    assert(femu_ea_position_parse(original, &parsed) == valid);
    if (valid) assert(!strcmp(parsed.id, sample.id) && !strcmp(parsed.uid, sample.uid) && parsed.project_number == sample.project_number);
    cases++;
  }
  assert(cases && feof(positions));
  fclose(positions);
  assert(!femu_ea_position_parse("A", &parsed));
  assert(!femu_ea_position_parse("===", &parsed));
  assert(femu_ea_channels_delete(s, ch, 12000ULL, op, sizeof(op)) == FEMU_EA_CHANGE_DONE);
  assert(femu_ea_channels_delete(s, ch, 12000ULL, op, sizeof(op)) == FEMU_EA_CHANGE_CONFLICT);
  lk = femu_ea_channels_lookup(s, ch, 12500ULL);
  assert(lk.kind == FEMU_EA_LOOKUP_DELETING);
  lk = femu_ea_channels_lookup(s, ch, 13000ULL);
  assert(lk.kind == FEMU_EA_LOOKUP_ABSENT);
  femu_ea_channel_store_destroy(s);
}

static void test_strict_helpers(void) {
  char timestamp[40];
  femu_ea_rfc3339(UINT64_MAX, timestamp);
  assert(strcmp(timestamp, "2554-07-21T23:34:33.709551615Z") == 0);

  femu_ea_strict_route_t route = {.kind = FEMU_EA_STRICT_ROUTE_PUBLISH};
  memset(route.project, 'p', sizeof(route.project) - 1U);
  memset(route.location, 'l', sizeof(route.location) - 1U);
  memset(route.channel, 'c', sizeof(route.channel) - 1U);
  femu_ea_strict_input_t input = {.route = &route, .body = (const uint8_t *)"{}", .body_len = 2U};
  femu_ea_strict_world_t world = {.project = route.project};
  femu_ea_strict_ctx_t ctx = {0};
  femu_ea_strict_outcome_t result;
  femu_ea_strict_evaluate(&input, &world, &ctx, &result);
  assert(result.status == 400U && result.body && strstr(result.body, "No events provided."));
  femu_ea_strict_outcome_free(&result);

  /* A stored prefix must not match a longer publish target. */
  char full[sizeof(route) + sizeof("projects//locations//channels/")];
  int len = snprintf(full, sizeof(full), "projects/%s/locations/%s/channels/%s", route.project, route.location, route.channel);
  assert(len >= (int)sizeof(result.channel) && (size_t)len < sizeof(full));
  full[sizeof(result.channel) - 1U] = '\0';
  world.channels = femu_ea_channel_store_create();
  assert(world.channels && femu_ea_channels_declare(world.channels, full, 0U));
  static const char event[] = "{\"events\":[{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"id\":\"one\"}]}";
  input.body = (const uint8_t *)event;
  input.body_len = sizeof(event) - 1U;
  femu_ea_strict_evaluate(&input, &world, &ctx, &result);
  assert(result.status == 404U);
  femu_ea_strict_outcome_free(&result);

  /* A page token must preserve the full ID of a declared channel. */
  route.kind = FEMU_EA_STRICT_ROUTE_LIST_CHANNELS;
  strcpy(route.location, "-");
  input.query = "pageSizeX=0&&pageSize=1&pageSize=0";
  input.body = NULL;
  input.body_len = 0U;
  strcpy(route.project, "demo-p");
  char name[256] = "projects/demo-p/locations/us-central1/channels/";
  size_t prefix = strlen(name);
  memset(name + prefix, 'x', 128U);
  name[prefix + 128U] = '\0';
  assert(femu_ea_channels_declare(world.channels, name, 2U));
  assert(femu_ea_channels_declare(world.channels, "projects/demo-p/locations/us-central1/channels/last", 3U));
  world.now_ns = 4U;
  femu_ea_strict_evaluate(&input, &world, &ctx, &result);
  assert(result.status == 200U && result.body);
  const char *key = "\"nextPageToken\": \"";
  const char *start = strstr(result.body, key);
  assert(start);
  start += strlen(key);
  const char *end = strchr(start, '"');
  char token[2048];
  assert(end && (size_t)(end - start) < sizeof(token));
  memcpy(token, start, (size_t)(end - start));
  token[end - start] = '\0';
  femu_ea_position_t position;
  assert(femu_ea_position_parse(token, &position));
  assert(strcmp(position.id, name + prefix) == 0);
  femu_ea_strict_outcome_free(&result);
  input.query = "pageSize=&pageSize=-1";
  femu_ea_strict_evaluate(&input, &world, &ctx, &result);
  assert(result.status == 200U);
  femu_ea_strict_outcome_free(&result);
  input.query = "pageSize=-1&pageSize=1";
  femu_ea_strict_evaluate(&input, &world, &ctx, &result);
  assert(result.status == 400U && strstr(result.body, "page_size"));
  femu_ea_strict_outcome_free(&result);
  input.query = "pageSize=x";
  femu_ea_strict_evaluate(&input, &world, &ctx, &result);
  assert(result.status == 501U && strstr(result.body, "not a number"));
  femu_ea_strict_outcome_free(&result);
  input.query = NULL;
  const char *locations[] = {"africa-south1", "us-west4", "europe-west1", "us-west", "west4"};
  for (size_t i = 0U; i < sizeof(locations) / sizeof(locations[0]); i++) {
    strcpy(route.location, locations[i]);
    femu_ea_strict_evaluate(&input, &world, &ctx, &result);
    assert(result.status == (i < 3U ? 200U : 403U));
    femu_ea_strict_outcome_free(&result);
  }
  world.request_id = "test-request";
  world.project = "demo-p";
  strcpy(route.location, "us-central1");
  route.kind = FEMU_EA_STRICT_ROUTE_CREATE_CHANNEL;
  input.query = "channelId=Bad_Id&channelId=valid";
  input.body = (const uint8_t *)"{\"name\":\"placeholder\"}";
  input.body_len = strlen((const char *)input.body);
  femu_ea_strict_evaluate(&input, &world, &ctx, &result);
  assert(result.status == 400U && strstr(result.body, "Bad_Id") && strstr(result.body, "test-request"));
  femu_ea_strict_outcome_free(&result);
  input.query = "channelId=last";
  femu_ea_strict_evaluate(&input, &world, &ctx, &result);
  assert(result.status == 409U && strstr(result.body, "ALREADY_EXISTS"));
  assert(strstr(result.body, "Resource 'projects/demo-p/locations/us-central1/channels/last' already exists"));
  assert(strstr(result.body, "\"resourceName\": \"projects/demo-p/locations/us-central1/channels/last\""));
  assert(strstr(result.body, "type.googleapis.com/google.rpc.ResourceInfo"));
  femu_ea_strict_outcome_free(&result);
  input.query = NULL;
  route.kind = FEMU_EA_STRICT_ROUTE_GET_OPERATION;
  strcpy(route.operation, "missing");
  femu_ea_strict_evaluate(&input, &world, &ctx, &result);
  assert(result.status == 404U && strstr(result.body, "NOT_FOUND"));
  assert(strstr(result.body, "Resource 'projects/demo-p/locations/us-central1/operations/missing' was not found"));
  assert(strstr(result.body, "\"resourceName\": \"projects/demo-p/locations/us-central1/operations/missing\""));
  assert(strstr(result.body, "type.googleapis.com/google.rpc.ResourceInfo"));
  femu_ea_strict_outcome_free(&result);
  route.kind = FEMU_EA_STRICT_ROUTE_PUBLISH;
  strcpy(route.channel, "last");
  static const char complete[] =
      "{\"events\":[{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"id\":\"one\",\"type\":\"example.done\",\"source\":\"src\",\"specVersion\":\"1.0\","
      "\"attributes\":{\"datacontenttype\":{\"ceString\":\"application/json\"},\"region\":{\"ceString\":\"west\"}},\"textData\":\"{}\"}]}";
  input.body = (const uint8_t *)complete;
  input.body_len = sizeof(complete) - 1U;
  femu_ea_strict_evaluate(&input, &world, &ctx, &result);
  assert(result.status == 200U && result.body);
  femu_ea_strict_outcome_free(&result);
  static const char wrong[] = "{\"events\":[{\"@type\":\"" FEMU_EA_CLOUD_EVENT_TYPE_URL "\",\"id\":{\"z\":1,\"a\":2,\"z\":3}}]}";
  input.body = (const uint8_t *)wrong;
  input.body_len = sizeof(wrong) - 1U;
  femu_ea_strict_evaluate(&input, &world, &ctx, &result);
  assert(result.status == 400U && strstr(result.body, "\\\"a\\\":2,\\\"z\\\":3"));
  femu_ea_strict_outcome_free(&result);
  input.body = (const uint8_t *)"{\"unknown\":1}";
  input.body_len = strlen((const char *)input.body);
  femu_ea_strict_evaluate(&input, &world, &ctx, &result);
  assert(result.status == 400U && strstr(result.body, "unknown"));
  femu_ea_strict_outcome_free(&result);
  route.kind = FEMU_EA_STRICT_ROUTE_LIST_CHANNELS;
  strcpy(route.project, "other");
  femu_ea_strict_evaluate(&input, &world, &ctx, &result);
  assert(result.status == 403U && strstr(result.body, "CONSUMER_INVALID"));
  femu_ea_strict_outcome_free(&result);
  ctx.auth_production = true;
  femu_ea_strict_evaluate(&input, &world, &ctx, &result);
  assert(result.status == 401U && strstr(result.body, "google.cloud.eventarc.v1.Eventarc.ListChannels"));
  femu_ea_strict_outcome_free(&result);
  input.bearer = "ya29.example";
  ctx.oauth.configured = true;
  femu_ea_strict_evaluate(&input, &world, &ctx, &result);
  assert(result.status == 401U && result.www_authenticate && strstr(result.www_authenticate, "invalid_token"));
  femu_ea_strict_outcome_free(&result);
  femu_ea_channel_store_destroy(world.channels);

  assert(femu_ea_varint_len(0) == 1U);
  assert(femu_ea_varint_len(127) == 1U);
  assert(femu_ea_varint_len(128) == 2U);
  assert(femu_ea_field_len(5) == 7U);
  assert(femu_ea_entry_size(5U, 127U) == 139U && femu_ea_entry_size(5U, 128U) == 141U);
  assert(femu_ea_entry_size(UINT64_MAX, 1U) == UINT64_MAX);
  uint64_t wire;
  assert(femu_ea_mapped_message(1U, 1U, 1U, 1U, 1U, &wire) && wire == 66U);
  assert(!femu_ea_mapped_message(0U, 1U, 1U, 1U, 1U, &wire) && !wire);
  assert(!femu_ea_mapped_message(1U, 1U, 1U, 0U, 1U, &wire) && !wire);
  assert(femu_ea_mapped_message(1U, UINT64_MAX, 1U, 1U, 1U, &wire) && wire == UINT64_MAX);

  size_t blen = 0U;
  assert(femu_ea_base64_len("AAE=", 4U, &blen) && blen == 2U);
  assert(!femu_ea_base64_len("A", 1U, &blen));

  int64_t sec = 0;
  uint32_t nsec = 0U;
  assert(femu_ea_parse_rfc3339_ts("2026-01-01T00:00:00Z", 20U, &sec, &nsec) && nsec == 0U);
  assert(!femu_ea_parse_rfc3339_ts("2026-01-01 00:00:00Z", 20U, &sec, &nsec));
  assert(!femu_ea_parse_rfc3339_ts("2026-01-01T00:00:00z", 20U, &sec, &nsec));
  for (unsigned i = 128U; i <= 255U; i++) {
    char high[] = "2026-01-01T00:00:00Z";
    high[0] = (char)i;
    assert(!femu_ea_base64_len(high, 2U, &blen) && !blen);
    assert(!femu_ea_parse_rfc3339_ts(high, 20U, &sec, &nsec) && sec == 0 && nsec == 0U);
  }
  assert(femu_ea_base64_len("-_+/", 4U, &blen) && blen == 3U);
  assert(femu_ea_base64_len("AA==", 4U, &blen) && blen == 1U);
  assert(!femu_ea_base64_len("=AAA", 4U, &blen) && !blen);
  assert(femu_ea_parse_rfc3339_ts("1970-01-01T01:00:00.123456789+01:00", 35U, &sec, &nsec) && sec == 0 && nsec == 123456789U);
  assert(!femu_ea_parse_rfc3339_ts("1970-01-01T01:00:00.1234567890+01:00", 36U, &sec, &nsec) && sec == 0 && nsec == 0U);

  assert(femu_ea_classify_token(NULL) == FEMU_EA_CRED_MISSING);
  assert(femu_ea_classify_token("ya29.abc") == FEMU_EA_CRED_WELL_FORMED);
  assert(femu_ea_classify_token("aaa.bbb.ccc") == FEMU_EA_CRED_JWT);
  assert(femu_ea_classify_token("not-a-token") == FEMU_EA_CRED_MALFORMED);
}

void test_eventarc(void) {
  test_routes_and_registry();
  test_channels_and_tokens();
  test_strict_helpers();
}
