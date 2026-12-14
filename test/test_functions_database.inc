static FEMU_TEST_NOINLINE void test_functions_database(void) {
  const char *manifest = getenv("FEMU_TEST_DATABASE_MANIFEST");
  if (!manifest) manifest =
      "{\"functions\":[{\"name\":\"one\",\"generation\":1,\"trigger\":{\"type\":\"database\",\"instance\":\"demo-*\","
      "\"ref\":\"/items/{id}\",\"eventType\":\"google.firebase.database.ref.v1.written\"}},"
      "{\"name\":\"two\",\"generation\":2,\"trigger\":{\"type\":\"database\",\"ref\":\"/items/{id}\","
      "\"eventType\":\"google.firebase.database.ref.v1.written\"}}]}";
  femu_server_t *srv = calloc(1, sizeof(*srv));
  CHECK(srv);
  strcpy(srv->project_id, "demo-test");
  srv->services.profile.kind = FEMU_PROFILE_EMULATOR;
  femu_vclock_init_following(&srv->clock, femu_i128_zero(), femu_i128_zero());
  femu_fn_runtime_t *rt = femu_fn_test_database_create(srv, manifest);
  CHECK(rt && femu_fn_database_enabled(rt));
  const femu_fn_outbox_t *box = femu_fn_test_outbox(rt);
  const femu_rtdb_rest_observer_t observer = {.publish = femu_fn_database_publish, .publish_ctx = rt};
  femu_rtdb_db_t *db = rt5_db(false, false);
  const char *methods[] = {"PUT", "PUT", "PATCH", "DELETE", "POST"};
  const char *body[] = {"{\"n\":1,\"keep\":true,\"gone\":3}", "{\"n\":1,\"keep\":true,\"gone\":3}",
                        "{\"a/n\":2,\"a/gone\":null,\"b\":4}", "", "7"};
  bool dump = getenv("FEMU_TEST_DATABASE_MANIFEST") != NULL;
  unsigned width = dump ? 4 : 2;
  unsigned counts[] = {1, 1, 3, 4, 5};
  for (unsigned i = 0; i < 5; i++) {
    femu_rtdb_request_t req = {.method = femu_slice_from_cstr(methods[i]), .body = femu_slice_from_cstr(body[i]),
        .target = femu_slice_from_cstr(i == 2 || i == 4 ? "/items.json?ns=demo-test&access_token=owner"
                                                        : "/items/a.json?ns=demo-test&access_token=owner")};
    femu_rtdb_response_t resp = {0};
    femu_rtdb_rest_handle_observed(db, &req, 0, false, &observer, &resp);
    CHECK(resp.status == 200 && box->active_count == counts[i] * width);
    femu_rtdb_response_free(&resp);
  }
  if (dump) {
    for (unsigned i = 0; i < 4 * width; i++)
      printf("EVENT %s %s\n", box->active[i].function_name, box->active[i].event_json);
  } else {
    CHECK(strstr(box->active[0].event_json, "\"data\":null,\"delta\":{\"gone\":3,\"keep\":true,\"n\":1}"));
    CHECK(strstr(box->active[2].event_json, "\"data\":{\"gone\":3,\"keep\":true,\"n\":1},\"delta\":{\"gone\":null,\"n\":2}"));
    CHECK(strstr(box->active[3].event_json, "\"ref\":\"items/b\""));
    CHECK(strstr(box->active[6].event_json, "\"data\":{\"keep\":true,\"n\":2},\"delta\":null"));
    CHECK(strstr(box->active[8].event_json, "\"data\":null,\"delta\":7"));
    rt_ws_log_t log = {0};
    femu_rtdb_ws_t *ws = rt_ws_open_test(db, &log);
    rt_ws_expect(ws, &log, "auth", "{\"cred\":\"" RT5_JWT "\"}", "\"uid\":\"u1\"");
    const char *messages[] = {
        "{\"t\":\"d\",\"d\":{\"a\":\"p\",\"b\":{\"p\":\"items/c\",\"d\":3}}}",
        "{\"t\":\"d\",\"d\":{\"a\":\"m\",\"b\":{\"p\":\"items\",\"d\":{\"c\":null,\"d\":5}}}}"};
    for (unsigned i = 0; i < 2; i++)
      CHECK(femu_rtdb_ws_receive(ws, femu_slice_from_cstr(messages[i]), 1000, &observer) == 0);
    CHECK(box->active_count == 16);
    CHECK(strstr(box->active[10].event_json, "\"authid\":\"u1\"") && strstr(box->active[10].event_json, "\"auth\":"));
    CHECK(!strstr(box->active[11].event_json, "\"auth\":"));
    CHECK(strstr(box->active[12].event_json, "\"data\":3,\"delta\":null"));
    CHECK(strstr(box->active[13].event_json, "\"data\":null,\"delta\":5"));
    femu_rtdb_ws_disconnect(ws, 1000, NULL);
    srv->services.profile.kind = FEMU_PROFILE_STRICT;
    femu_rtdb_request_t req = {.method = femu_slice_from_cstr("PUT"),
        .target = femu_slice_from_cstr("/items/2.json?ns=demo-test"),
        .body = femu_slice_from_cstr("2")};
    femu_rtdb_response_t resp = {0};
    femu_rtdb_rest_handle_observed(db, &req, 0, false, &observer, &resp);
    CHECK(resp.status == 200 && box->active_count == 18);
    CHECK(strlen(box->active[16].event_id) == 28 && strstr(box->active[16].event_json, "unauthenticated"));
    CHECK(!strstr(box->active[17].event_json, "authtype"));
    req.target = femu_slice_from_cstr("/items.json?ns=demo-test");
    req.method = femu_slice_from_cstr("PATCH");
    req.body = femu_slice_from_cstr("{\"2\":null,\"10\":10}");
    femu_rtdb_rest_handle_observed(db, &req, 0, false, &observer, &resp);
    CHECK(resp.status == 200 && box->active_count == 22);
    CHECK(strstr(box->active[18].event_json, "\"ref\":\"items/2\""));
    CHECK(strstr(box->active[19].event_json, "\"ref\":\"items/10\""));
    femu_fn_runtime_set_background_triggers(rt, false);
    CHECK(!femu_fn_database_enabled(rt));
    req.body = femu_slice_from_cstr("{\"10\":11}");
    femu_rtdb_rest_handle_observed(db, &req, 0, false, &observer, &resp);
    CHECK(resp.status == 200 && box->active_count == 22);
    femu_rtdb_response_free(&resp);
  }
  CHECK(!femu_fn_runtime_is_quiescent(rt, true));
  CHECK(!femu_fn_runtime_is_quiescent(rt, false));
  femu_rtdb_db_destroy(db);
  femu_fn_test_database_destroy(rt);
  free(srv);
}
