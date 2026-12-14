#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_arena.h"
#include "femu_crypto.h"
#include "femu_eventarc.h"
#include "femu_eventarc_channels.h"
#include "femu_eventarc_strict.h"

static void test_routes_and_registry(void) {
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
  femu_ea_registry_init(&reg, 16U, 65536U);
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
                                attrs, 1U, 10U, &fns, &fcount, &lim));
  assert(fcount == 1U && strcmp(fns[0], "fn1") == 0);
  free(fns);

  /* Embedded NUL in event_type must not truncate and match "com.ex.ev". */
  const char nul_et[12] = "com.ex.ev\0x";
  assert(femu_ea_registry_match(&reg, "projects/demo-p/locations/us-central1/channels/ch1", nul_et, 11U,
                                attrs, 1U, 10U, &fns, &fcount, &lim));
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

  femu_ea_registry_destroy(&reg);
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

  femu_ea_position_t pos = {"us-central1", femu_ea_project_number("demo-p"), "ch1", ""};
  snprintf(pos.uid, sizeof(pos.uid), "%s", lk.view.uid);
  char tok[1024];
  assert(femu_ea_position_encode(&pos, tok, sizeof(tok)));
  femu_ea_position_t parsed;
  assert(femu_ea_position_parse(tok, &parsed));
  assert(strcmp(parsed.location, "us-central1") == 0 && strcmp(parsed.id, "ch1") == 0 &&
         strcmp(parsed.uid, lk.view.uid) == 0 && parsed.project_number == pos.project_number);

  assert(femu_ea_channels_delete(s, ch, 12000ULL, op, sizeof(op)) == FEMU_EA_CHANGE_DONE);
  assert(femu_ea_channels_delete(s, ch, 12000ULL, op, sizeof(op)) == FEMU_EA_CHANGE_CONFLICT);
  lk = femu_ea_channels_lookup(s, ch, 12500ULL);
  assert(lk.kind == FEMU_EA_LOOKUP_DELETING);
  lk = femu_ea_channels_lookup(s, ch, 13000ULL);
  assert(lk.kind == FEMU_EA_LOOKUP_ABSENT);
  femu_ea_channel_store_destroy(s);
}

static void test_strict_helpers(void) {
  assert(femu_ea_varint_len(0) == 1U);
  assert(femu_ea_varint_len(127) == 1U);
  assert(femu_ea_varint_len(128) == 2U);
  assert(femu_ea_field_len(5) == 7U);

  size_t blen = 0U;
  assert(femu_ea_base64_len("AAE=", 4U, &blen) && blen == 2U);
  assert(!femu_ea_base64_len("A", 1U, &blen));

  int64_t sec = 0;
  uint32_t nsec = 0U;
  assert(femu_ea_parse_rfc3339_ts("2026-01-01T00:00:00Z", 20U, &sec, &nsec) && nsec == 0U);
  assert(!femu_ea_parse_rfc3339_ts("2026-01-01 00:00:00Z", 20U, &sec, &nsec));
  assert(!femu_ea_parse_rfc3339_ts("2026-01-01T00:00:00z", 20U, &sec, &nsec));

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
