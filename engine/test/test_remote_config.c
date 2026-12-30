#include "femu_remote_config.h"
#include "femu_rc_fields.h"
#include <zlib.h>

static FEMU_TEST_NOINLINE void test_remote_config(void) {
  femu_server_t *srv = calloc(1, sizeof(*srv));
  CHECK(srv != NULL);
  strcpy(srv->project_id, "p");
  femu_vclock_init_frozen(&srv->clock, femu_i128_zero(), true);
  CHECK(femu_arena_init(&srv->scratch_arena, 4096));
  const char *base = "/v1/projects/p/remoteConfig";
  const char *doc = "{\"conditions\":[{\"name\":\"yes\",\"expression\":\"percent <= 100\"}],"
                    "\"parameters\":{\"end\":{\"defaultValue\":{\"value\":\"a]]>b\"}},\"x\":{\"defaultValue\":{\"value\":\"<&\"},\"conditionalValues\":{\"yes\":{\"value\":\"win\"}}}}}";
  femu_http1_req_t req = {0};
  femu_rc_reply_t reply;
#define RC_RUN(method_, path_, query_, data_, status_) do { \
    req.method = femu_slice_from_cstr(method_); req.path_raw = femu_slice_from_cstr(path_); \
    req.query_raw = femu_slice_from_cstr(query_); req.body = femu_slice_from_cstr(data_); \
    CHECK(femu_rc_dispatch(srv, &req, true, false, &reply)); CHECK(reply.status == status_); \
  } while (0)
#define RC_HAS(s) CHECK(strstr((const char *)reply.body.ptr, s) != NULL)
  /* A rejected preflight cannot trigger the client exception on other methods, paths or projects. */
  req.path_raw = femu_slice_from_cstr("/v1/projects/p/namespaces/firebase:fetch");
  CHECK(!femu_rc_is_client_preflight(srv, &req));
  req.header_count = 1;
  req.headers[0] = (femu_http_header_t){femu_slice_from_cstr("Access-Control-Request-Method"), femu_slice_from_cstr("GET")};
  CHECK(!femu_rc_is_client_preflight(srv, &req));
  req.headers[0].value = femu_slice_from_cstr("POST");
  CHECK(femu_rc_is_client_preflight(srv, &req));
  req.path_raw = femu_slice_from_cstr("/v1/projects/p/namespaces/firebase:streamFetchInvalidations");
  CHECK(femu_rc_is_client_preflight(srv, &req));
  req.path_raw = femu_slice_from_cstr("/v1/projects/q/namespaces/firebase:fetch");
  CHECK(!femu_rc_is_client_preflight(srv, &req));
  req.path_raw = femu_slice_from_cstr("/v1/projects/p/remoteConfig");
  CHECK(!femu_rc_is_client_preflight(srv, &req));
  femu_profile_project_number_t project = {.project = femu_slice_from_cstr("p"), .number = 123};
  srv->services.profile.auth_project_numbers = &project;
  srv->services.profile.auth_project_number_count = 1;
  req.path_raw = femu_slice_from_cstr("/v1/projects/123/namespaces/firebase:fetch");
  CHECK(femu_rc_is_client_preflight(srv, &req));
  srv->services.profile.auth_project_numbers = NULL;
  srv->services.profile.auth_project_number_count = 0;
  req.header_count = 0;
  femu_rc_store_t *initial[2] = {0};
  CHECK(femu_rc_save(initial, srv));
  RC_RUN("GET", "/v1/projects/p/remoteConfig:listVersions", "pageSize=1&page_size=2", "", 400);
  RC_HAS("Unsupported or duplicate");
  RC_RUN("GET", "/v1/projects/p/remoteConfig:listVersions", "versionNumber=1", "", 400);
  RC_RUN("GET", "/v1/projects/p/remoteConfig:listVersions", "end_version_number=1&page_size=1", "", 200);

  const char *server = "/v1/projects/p/namespaces/firebase-server/remoteConfig";
  RC_RUN("GET", server, "", "", 200);
  femu_slice_t initial_tag = reply.tag;
  CHECK(initial_tag.len);
  RC_RUN("GET", base, "", "", 200);
  for (unsigned ns = 0; ns < 2; ns++) {
    CHECK(initial[ns] && initial[ns]->id[0] && !strcmp(initial[ns]->id, srv->remote_config[ns]->id));
  }
  CHECK(femu_rc_copy(srv->remote_config, initial));
  femu_rc_clear(initial);
  RC_RUN("GET", server, "", "", 200);
  CHECK(femu_slice_eq(initial_tag, reply.tag));
  RC_RUN("GET", base, "", "", 200);
  CHECK(!reply.tag.len);
  RC_RUN("PUT", base, "", doc, 400);
  RC_RUN("PUT", base, "", "{\"parameters\":{\"flag\":{\"defaultValue\":{\"value\":[]}}}}", 400);
  RC_HAS("parameter value must be a string");
  CHECK(!strstr((const char *)reply.body.ptr, "fieldViolations"));
  RC_RUN("PUT", base, "", "{\"parameters\":{\"flag\":{\"defaultValue\":{\"value\":{}}}}}", 400);
  RC_HAS("parameter value must be a string");
  RC_RUN("PUT", base, "", "{\"parameters\":{\"flag\":{\"defaultValue\":{\"value\":5}}}}", 400);
  RC_HAS("TYPE_STRING");
  RC_HAS("fieldViolations");
  RC_RUN("PUT", base, "", "{\"parameters\":{\"flag\":{\"defaultValue\":{\"value\":true}}}}", 400);
  RC_HAS("TYPE_STRING");
  RC_HAS("fieldViolations");
  RC_RUN("PUT", base, "", "{\"parameters\":[]}", 400);
  RC_HAS("Invalid value at 'remote_config' (Map), Cannot bind a list to map for field 'parameters'.");
  RC_RUN("PUT", base, "", "{\"parameters\":{},\"parameterGroups\":[]}", 400);
  RC_HAS("Invalid value at 'remote_config' (Map), Cannot bind a list to map for field 'parameterGroups'.");
  const char *bad_type = "{\"parameters\":{\"flag\":{\"conditionalValues\":[]}}}";
  RC_RUN("PUT", base, "", bad_type, 400);
  RC_HAS("INVALID_ARGUMENT");
  req.header_count = 1;
  req.headers[0] = (femu_http_header_t){femu_slice_from_cstr("if-match"), femu_slice_from_cstr("stale")};
  RC_RUN("PUT", base, "validateOnly=true", bad_type, 400);
  RC_HAS("conditionalValues");
  RC_RUN("PUT", base, "", "{\"parameters\":{\"bad-key\":{}}}", 412);
  req.headers[0] = (femu_http_header_t){femu_slice_from_cstr("if-match"), femu_slice_from_cstr("*")};
  const char *nulls = "{\"conditions\":null,\"version\":null,\"parameterGroups\":null,"
                      "\"parameters\":{\"p1\":{\"description\":null,\"conditionalValues\":null,"
                      "\"valueType\":null,\"defaultValue\":null}}}";
  RC_RUN("PUT", base, "validate_only=true", nulls, 200);
  RC_HAS("\"p1\"");
  CHECK(!strstr((const char *)reply.body.ptr, ": null"));
  RC_RUN("PUT", base, "validateOnly=true", "{\"parameters\":null}", 200);
  RC_RUN("PUT", base, "validateOnly=true",
         "{\"conditions\":[{\"name\":\"yes\",\"expression\":\"percent <= 100\",\"tagColor\":null}],"
         "\"parameterGroups\":{\"empty\":{\"description\":null,\"parameters\":null},"
         "\"group\":{\"parameters\":{\"x\":{\"defaultValue\":{\"value\":\"ok\",\"useInAppDefault\":null}}}}}}", 200);
  RC_HAS("\"ok\"");
  CHECK(!strstr((const char *)reply.body.ptr, ": null"));
  /* A value with only null fields is the same empty literal that a typed default must validate. */
  RC_RUN("PUT", base, "validate_only=true", "{\"parameters\":{\"x\":{\"valueType\":\"NUMBER\",\"defaultValue\":{\"value\":null}}}}", 400);
  RC_HAS("PARAM_VALUE_TYPE_MISMATCH");
  RC_RUN("PUT", base, "validate_only=true", "{\"parameters\":{\"x\":{\"valueType\":\"NUMBER\",\"defaultValue\":{\"useInAppDefault\":null}}}}", 400);
  RC_HAS("PARAM_VALUE_TYPE_MISMATCH");
  RC_RUN("PUT", base, "validate_only=true",
         "{\"parameterGroups\":{\"g\":{\"parameters\":{\"x\":{\"valueType\":\"NUMBER\",\"defaultValue\":{\"useInAppDefault\":true}}}}}}", 200);
  RC_HAS("\"useInAppDefault\": true");
  RC_HAS("\"valueType\": \"NUMBER\"");
  RC_RUN("PUT", base, "validate_only=true", "{\"parameterGroups\":{\"g\":{\"parameters\":{\"x\":{\"defaultValue\":null}}}}}", 200);
  RC_HAS("\"defaultValue\"");
  RC_HAS("\"value\": \"\"");
  RC_RUN("PUT", base, "validate_only=true",
         "{\"parameters\":{\"x\":{\"valueType\":\"PARAMETER_VALUE_TYPE_UNSPECIFIED\",\"defaultValue\":{\"value\":\"ok\"}}}}", 200);
  RC_HAS("\"value\": \"ok\"");
  CHECK(!strstr((const char *)reply.body.ptr, "valueType"));
  /* All subsets of optional nulls have the same wire representation as omission. */
  femu_slice_t omitted = {0};
  for (unsigned mask = 0U; mask < 64U; ++mask) {
    char payload[320];
    snprintf(payload, sizeof(payload), "{%s%s\"parameters\":{\"p1\":{%s%s%s\"defaultValue\":{%s}}}}",
             mask & 1U ? "\"conditions\":null," : "", mask & 2U ? "\"parameterGroups\":null," : "",
             mask & 4U ? "\"description\":null," : "", mask & 8U ? "\"conditionalValues\":null," : "",
             mask & 16U ? "\"valueType\":null," : "", mask & 32U ? "\"value\":null" : "");
    RC_RUN("PUT", base, "validate_only=true", payload, 200);
    if (mask == 0U) omitted = reply.body;
    CHECK(femu_slice_eq(omitted, reply.body));
  }
  CHECK(femu_rc_optional_kind(NULL) == RC_MISSING);
  for (uint32_t tag = 0; tag < RC_MISSING; ++tag) {
    femu_json_val_t val = {.kind = (femu_json_kind_t)tag};
    CHECK(femu_rc_optional_kind(&val) == (tag ? tag : RC_MISSING));
  }
  const char *bad_fields[] = {"{\"conditions\":\"not-an-array\"}", "{\"parameters\":{\"x\":null}}",
                              "{\"parameters\":{\"x\":{\"description\":false}}}", "{\"parameterGroups\":{\"g\":null}}",
                              "{\"parameters\":{\"x\":{\"defaultValue\":3}}}", "{\"conditions\":[null]}",
                              "{\"parameters\":{\"x\":{\"conditionalValues\":{\"yes\":null}}}}"};
  for (size_t i = 0U; i < sizeof(bad_fields) / sizeof(*bad_fields); ++i) {
    RC_RUN("PUT", base, "validate_only=true", bad_fields[i], 400);
    RC_HAS("INVALID_ARGUMENT");
  }
  RC_RUN("PUT", base, "validate_only=true", "{\"parameterGroups\":{\"g\":{\"parameters\":[]}}}", 400);
  RC_HAS("invalid parameter group");
  RC_RUN("PUT", base, "validate_only=true", "{\"parameterGroups\":{\"g\":{\"parameters\":{\"x\":{\"defaultValue\":{\"value\":1}}}}}}", 400);
  RC_HAS("parameter value must be a string");
  RC_RUN("PUT", base, "validate_only=true", "{\"parameters\":{\"x\":{\"conditionalValues\":{\"yes\":{\"value\":1}}}}}", 400);
  RC_HAS("parameter value must be a string");
  RC_RUN("PUT", base, "validate_only=true", "{\"parameters\":{\"x\":{\"defaultValue\":{\"value\":\"ok\",\"useInAppDefault\":true}}}}", 400);
  RC_HAS("invalid defaultValue");
  RC_RUN("PUT", base, "validate_only=true",
         "{\"conditions\":[{\"name\":\"yes\",\"expression\":\"percent <= 100\"}],"
         "\"parameters\":{\"x\":{\"conditionalValues\":{\"yes\":{\"value\":\"ok\",\"useInAppDefault\":true}}}}}", 400);
  RC_HAS("invalid value for condition");
  for (size_t n = 0U; n <= 4U; n++) {
    for (unsigned mask = 0U; mask < 4U; mask++) {
      size_t dropped = (mask & 1U) + (mask >> 1U);
      CHECK(femu_rc_value_fields(n, mask & 1U, mask & 2U) == (dropped < n ? n - dropped : 0U));
    }
  }
  /* Version wrap is a failure before publication even for a forced write. */
  CHECK(srv->remote_config[0]->head == 0U);
  srv->remote_config[0]->head = UINT64_MAX;
  RC_RUN("PUT", base, "", "{}", 500);
  CHECK(rc_eq(reply.body, "{\"error\":{\"code\":500,\"status\":\"INTERNAL\"}}"));
  CHECK(!strcmp(reply.reason, "Internal Server Error"));
  CHECK(!reply.tag.ptr && !reply.tag.len && srv->remote_config[0]->head == UINT64_MAX);
  srv->remote_config[0]->head = 0U;
  RC_RUN("PUT", base, "", "{\"parameters\":{\"bad-key\":{}}}", 400);
  RC_HAS("INVALID_KEY");
  RC_RUN("PUT", base, "", "{\"parameters\":{\"flag\":{\"valueType\":\"BOOLEAN\",\"defaultValue\":{\"value\":\"bad\"}}}}", 400);
  RC_HAS("PARAM_VALUE_TYPE_MISMATCH");
  RC_RUN("PUT", base, "", "{\"parameters\":{\"flag\":{\"valueType\":\"INVALID\"}}}", 400);
  RC_HAS("fieldViolations");
  /* NUMBER consumes the entire decimal literal even when it exceeds the old 1 KiB copy buffer. */
  char number_doc[2304];
  const char *number_template = "{\"parameters\":{\"flag\":{\"valueType\":\"NUMBER\",\"defaultValue\":{\"value\":\"%s\"}}}}";
  const char *invalid_numbers[] = {" 1", "1 ", "0x1p2", "NaN", "inf", "1e9999", "1e"};
  for (size_t i = 0; i < sizeof(invalid_numbers) / sizeof(*invalid_numbers); i++) {
    int size = snprintf(number_doc, sizeof(number_doc), number_template, invalid_numbers[i]);
    CHECK(size > 0 && (size_t)size < sizeof(number_doc));
    RC_RUN("PUT", base, "validateOnly=true", number_doc, 400);
    RC_HAS("PARAM_VALUE_TYPE_MISMATCH");
  }
  char long_number[2049];
  memset(long_number, '0', sizeof(long_number));
  long_number[sizeof(long_number) - 2U] = '3';
  long_number[sizeof(long_number) - 1U] = 0;
  int written = snprintf(number_doc, sizeof(number_doc), number_template, long_number);
  CHECK(written > 0 && (size_t)written < sizeof(number_doc));
  RC_RUN("PUT", base, "validateOnly=true", number_doc, 200);
  srv->services.profile.kind = FEMU_PROFILE_STRICT;
  RC_RUN("PUT", base, "", "{\"conditions\":[{\"name\":\"bad\",\"expression\":\"percent <= 101\"}]}", 400);
  RC_HAS("out of range");
  const char *invalid[] = {"percent('s') <= 150", "percent('s') > 150", "percent('s') between 10 and 150",
                           "percent('s') between 50 and 10", "percent('s') >= 10", "percent('s') <= 50 && percent('s') > 101",
                           "percent('s') <= 100.000001", "percent('s') <= 0.0000001", "percent('s') between 10 and '20'",
                           "percent('s') <= 101 || true", "percent('s')", "percent('s) <= 10"};
  for (size_t i = 0; i < sizeof invalid / sizeof *invalid; ++i) {
    char body[256];
    snprintf(body, sizeof body, "{\"conditions\":[{\"name\":\"bad\",\"expression\":\"%s\"}]}", invalid[i]);
    RC_RUN("PUT", base, "validateOnly=true", body, 400);
    RC_HAS("VALIDATION_ERROR");
    RC_RUN("PUT", base, "", body, 400);
    RC_HAS("VALIDATION_ERROR");
  }
  RC_RUN("PUT", base, "validateOnly=true", "{\"conditions\":[{\"name\":\"ok\",\"expression\":\"percent('s') > 100\"}]}", 200);
  RC_RUN("PUT", base, "validateOnly=true", "{\"conditions\":[{\"name\":\"ok\",\"expression\":\"percent('s') > 100 && true\"}]}", 200);
  RC_RUN("PUT", base, "validateOnly=true", "{\"conditions\":[{\"name\":\"ok\",\"expression\":\"app.customSignal['k'].contains(['it\\\\'s percent(fake) \\\\'ok'])\"}]}", 200);
  RC_RUN("PUT", base, "validateOnly=true", "{\"conditions\":[{\"name\":\"ok\",\"expression\":\"percent('s') <= 50\"}]}", 200);
  RC_RUN("PUT", base, "validateOnly=true", "{\"conditions\":[{\"name\":\"ok\",\"expression\":\"percent('s') > 10 && percent('s') <= 50\"}]}", 200);
  RC_RUN("PUT", base, "validateOnly=true", "{\"conditions\":[{\"name\":\"ok\",\"expression\":\"percent('s') between 10 and 100\"}]}", 200);
  RC_RUN("PUT", base, "validateOnly=true", "{\"conditions\":[{\"name\":\"ok\",\"expression\":\"(percent('s') > 99.999999)\"}]}", 200);
  RC_RUN("PUT", base, "validateOnly=true", "{\"conditions\":[{\"name\":\"ok\",\"expression\":\"percent('s') <= 100\"}]}", 200);
  RC_RUN("PUT", base, "validateOnly=true", doc, 200);
  RC_RUN("PUT", base, "validateOnly=true", "{\"conditions\":[{\"name\":\"ok\",\"expression\":\"(percent <= 101)\"}]}", 200);
  RC_RUN("PUT", base, "", "{\"conditions\":[{\"name\":\"bad\",\"expression\":\"device.country in ['invalid']\"}]}", 400);
  RC_HAS("Invalid country code");
  RC_RUN("PUT", base, "", "{\"conditions\":[{\"name\":\"bad\",\"expression\":\"app.firebaseInstallationId in ['bad']\"}]}", 400);
  RC_HAS("Invalid firebase installation ids");
  RC_RUN("PUT", base, "", "{\"conditions\":[{\"name\":\"bad\",\"expression\":\"dateTime < dateTime('2026-01-01T00:00:00','Bad/Zone')\"}]}", 400);
  RC_HAS("Invalid time zone");
  srv->services.profile.kind = FEMU_PROFILE_EMULATOR;
  RC_RUN("PUT", base, "validateOnly=true", doc, 200);
  RC_RUN("PUT", base, "", doc, 200);
  RC_HAS("\"versionNumber\": \"1\"");
  femu_slice_t first = reply.tag, plain = reply.body;
  femu_http_header_t wire[5];
  size_t count;
  req.headers[1] = (femu_http_header_t){femu_slice_from_cstr("accept-encoding"),femu_slice_from_cstr("br, GZip")};
  req.header_count = 2;
  CHECK(femu_rc_wire(&srv->scratch_arena,&req,&reply,wire,&count));
  CHECK(count == 5 && rc_eq(wire[2].value,"gzip") && femu_slice_eq(wire[3].value,first));
  CHECK(rc_eq(wire[4].name,"Access-Control-Expose-Headers") && rc_eq(wire[4].value,"etag"));
  uint8_t decoded[4096];
  z_stream stream = {.next_in=(Bytef *)reply.body.ptr,.avail_in=(uInt)reply.body.len,.next_out=decoded,.avail_out=sizeof(decoded)};
  CHECK(inflateInit2(&stream,16+MAX_WBITS) == Z_OK);
  CHECK(inflate(&stream,Z_FINISH) == Z_STREAM_END);
  CHECK(femu_slice_eq(plain,femu_slice_from_bytes(decoded,stream.total_out)));
  CHECK(inflateEnd(&stream) == Z_OK);
  RC_RUN("GET", base, "", "", 200);
  req.headers[1].value = femu_slice_from_cstr("*, gzip;q=0");
  CHECK(femu_rc_wire(&srv->scratch_arena,&req,&reply,wire,&count));
  CHECK(count == 2 && reply.body.ptr[0] == '{');
  /* Last valid q wins. Invalid or empty values leave the previous decision intact. */
  const char *denied[] = {"gzip; Q= \t0  ", "gzip;q=0;q=0x1p2", "gzip;q=0;q=", "gzip;q=NaN", "gzip;q=00000000000000000000000000000000000000000000000000000000000000000"};
  for (size_t i = 0; i < sizeof(denied) / sizeof(*denied); i++) {
    req.headers[1].value = femu_slice_from_cstr(denied[i]);
    CHECK(femu_rc_wire(&srv->scratch_arena,&req,&reply,wire,&count));
    CHECK(count == 2 && reply.body.ptr[0] == '{');
  }
  req.headers[1].value = femu_slice_from_cstr("gzip;q=0; Q= \t1  ");
  CHECK(femu_rc_wire(&srv->scratch_arena,&req,&reply,wire,&count));
  CHECK(count == 5 && rc_eq(wire[2].value,"gzip"));
  req.header_count = 1;
  RC_RUN("POST", "/v1/projects/p/namespaces/firebase:fetch", "", "{}", 200);
  RC_HAS("\"x\": \"win\"");
  CHECK(femu_rc_wire(&srv->scratch_arena,&req,&reply,wire,&count));
  CHECK(count == 2 && rc_eq(wire[1].name,"Access-Control-Expose-Headers") && rc_eq(wire[1].value,"etag"));
  RC_RUN("GET", "/v1/projects/p/remoteConfig:downloadDefaults", "format=XML", "", 200);
  RC_HAS("&lt;&amp;");
  RC_HAS("a]]&gt;b");
  RC_RUN("GET", "/v1/projects/p/remoteConfig:downloadDefaults", "format=PLIST", "", 200);
  RC_HAS("<![CDATA[<&]]>");
  RC_HAS("a]]&gt;b");
  RC_RUN("GET", "/v1/projects/p/namespaces/firebase-server/remoteConfig", "", "", 200);
  CHECK(reply.tag.len);
  const char *plane = "/v1/projects/p/namespaces/firebase-server/serverRemoteConfig";
  RC_RUN("GET", plane, "", "", 404);
  RC_RUN("PUT", "/v1/projects/p/namespaces/firebase-server/remoteConfig", "", doc, 200);
  RC_RUN("GET", plane, "", "", 200);
  RC_HAS("microPercent");
  RC_HAS("isLegacy");
  RC_HAS("\"versionNumber\": \"1\"");
  femu_rc_store_t *saved[2] = {0};
  CHECK(femu_rc_copy(saved,srv->remote_config));
  /* Failure in the second namespace must release only the references the copy acquired. */
  femu_rc_store_t *unchanged = saved[0];
  femu_rc_version_t *published = femu_rc_find(srv->remote_config[0], 1U);
  femu_rc_version_t *saturated = femu_rc_find(srv->remote_config[1], 1U);
  CHECK(published != NULL && saturated != NULL);
  unsigned before_publish = published->extra_owners, before_server = saturated->extra_owners;
  saturated->extra_owners = UINT32_MAX;
  CHECK(!femu_rc_copy(saved, srv->remote_config));
  CHECK(saved[0] == unchanged && published->extra_owners == before_publish && saturated->extra_owners == UINT32_MAX);
  saturated->extra_owners = before_server;
  RC_RUN("PUT", base, "", "{\"conditions\":[{\"name\":\"a\",\"expression\":\"app.customSignal['age'] >= 5\"}],\"parameters\":{\"x\":{\"conditionalValues\":{\"a\":{\"value\":\"hit\"}}}}}", 200);
  RC_RUN("POST", "/v1/projects/p/namespaces/firebase:fetch", "", "{\"customSignals\":{\"age\":\" 5 \"}}", 200);
  RC_HAS("hit");
  femu_slice_t numeric_tag = reply.tag;
  RC_RUN("POST", "/v1/projects/p/namespaces/firebase:fetch", "", "{\"customSignals\":{\"age\":\"\\u00a05\\u3000\"}}", 200);
  CHECK(femu_slice_eq(numeric_tag, reply.tag));
  RC_HAS("hit");
  RC_RUN("PUT", "/v1/projects/p/namespaces/firebase-server/remoteConfig", "", "{}", 200);
  CHECK(femu_rc_copy(srv->remote_config,saved));
  femu_rc_clear(saved);
  CHECK(srv->remote_config[0]->head == 1 && srv->remote_config[1]->head == 1);
  RC_RUN("GET", base, "", "", 200);
  CHECK(femu_slice_eq(first,reply.tag));
  req.headers[0].value = first;
  RC_RUN("PUT", base, "", "{}", 200);
  RC_RUN("POST", "/v1/projects/p/namespaces/firebase:fetch", "", "{\"app_id\":\"1:123:web:demo\"}", 200);
  RC_HAS("EMPTY_CONFIG");
  RC_RUN("PUT", base, "", doc, 412);
  RC_RUN("POST", "/v1/projects/p/remoteConfig:rollback", "", "{\"versionNumber\":1}", 200);
  RC_HAS("ROLLBACK");
  RC_RUN("GET", "/v1/projects/p/remoteConfig:listVersions", "pageSize=1", "", 200);
  RC_HAS("\"nextPageToken\": \"2\"");
  req.headers[0].value = femu_slice_from_cstr("*");
  RC_RUN("GET", "/v1/projects/p/remoteConfig:listVersions", "startTime=1970-01-01T00:00:01Z", "", 200);
  CHECK(rc_eq(reply.body,"{}\n"));
  const char *signals = "{\"conditions\":[{\"name\":\"a\",\"expression\":\"(app.customSignal['k'].exactlyMatches(['yes']))\"}],"
                        "\"parameters\":{\"x\":{\"conditionalValues\":{\"a\":{\"value\":\"hit\"}}}},"
                        "\"parameterGroups\":{\"flags\":{\"parameters\":{\"a\":{\"defaultValue\":{\"value\":\"first\"}}}}}}";
  strcpy(srv->services.profile.remote_update_user[0],"test@example.org");
  RC_RUN("PUT", base, "", signals, 200);
  RC_HAS("test@example.org");
  RC_RUN("POST", "/v1/projects/p/namespaces/firebase:fetch", "", "{\"customSignals\":{\"k\":\"\\u00a0yes\\u3000\"}}", 200);
  CHECK(!strstr((const char *)reply.body.ptr, "hit"));
  RC_RUN("POST", "/v1/projects/p/namespaces/firebase:fetch", "", "{\"customSignals\":{\"k\":\"yes\"}}", 200);
  RC_HAS("\"x\": \"hit\"");
  /* Fetch hashes the group and top-level parameter together in lexical key order. */
  RC_HAS("\"a\": \"first\"");
  CHECK(rc_eq(reply.tag, "etag-p-firebase-fetch-923765704"));
  req.headers[1] = (femu_http_header_t){femu_slice_from_cstr("if-none-match"), reply.tag};
  req.header_count = 2;
  RC_RUN("POST", "/v1/projects/p/namespaces/firebase:fetch", "", "{\"customSignals\":{\"k\":\"yes\"}}", 200);
  RC_HAS("NO_CHANGE");
  req.headers[1] = (femu_http_header_t){femu_slice_from_cstr("content-encoding"),femu_slice_from_cstr("gzip")};
  RC_RUN("POST", "/v1/projects/p/namespaces/firebase:fetch", "", "{}", 400);
  static const uint8_t compressed[] = {31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 171, 86, 74, 46, 45, 46, 201, 207, 13, 206, 76, 207, 75, 204, 41, 86, 178, 170, 86, 202, 86, 178, 82, 170, 76, 45, 86, 170, 173, 5, 0, 203, 162, 41, 146, 29, 0, 0, 0};
  req.body = femu_slice_from_bytes(compressed,sizeof(compressed));
  CHECK(femu_rc_dispatch(srv,&req,false,false,&reply));
  CHECK(reply.status == 200);
  RC_HAS("\"x\": \"hit\"");
  /* gzip of {customSignals:{k:'yes',n:0x1f,},} */
  static const uint8_t native_good[] = {31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 171, 78, 46, 45, 46, 201, 207, 13, 206, 76, 207, 75, 204, 41, 182, 170, 206, 182, 82, 175, 76, 45, 86, 215, 201, 179, 50, 168, 48, 76, 211, 169, 213, 169, 5, 0, 177, 219, 189, 215, 34, 0, 0, 0};
  req.body = femu_slice_from_bytes(native_good, sizeof(native_good));
  CHECK(femu_rc_dispatch(srv, &req, false, false, &reply));
  CHECK(reply.status == 200);
  RC_HAS("\"x\": \"hit\"");
  /* gzip of {customSignals:{k:'yes',n:0x,},} */
  static const uint8_t native_bad[] = {31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 171, 78, 46, 45, 46, 201, 207, 13, 206, 76, 207, 75, 204, 41, 182, 170, 206, 182, 82, 175, 76, 45, 86, 215, 201, 179, 50, 168, 208, 169, 213, 169, 5, 0, 234, 31, 36, 14, 32, 0, 0, 0};
  req.body = femu_slice_from_bytes(native_bad, sizeof(native_bad));
  CHECK(femu_rc_dispatch(srv, &req, false, false, &reply));
  CHECK(reply.status == 400);
  RC_HAS("Invalid JSON payload");
  req.header_count = 1;
  CHECK(femu_rc_copy(saved,srv->remote_config));
  for (unsigned i = 0; i < 299; ++i) {
    femu_arena_destroy(&srv->scratch_arena);
    CHECK(femu_arena_init(&srv->scratch_arena, 4096));
    RC_RUN("PUT", base, "", "{}", 200);
  }
  RC_RUN("POST", "/v1/projects/p/remoteConfig:rollback", "", "{\"versionNumber\":3}", 404);
  RC_RUN("POST", "/v1/projects/p/remoteConfig:rollback", "", "{\"versionNumber\":4}", 200);
  RC_RUN("GET", base, "versionNumber=305", "", 200);
  CHECK(rc_eq(reply.body, "{}\n"));
  RC_RUN("GET", base, "versionNumber=5", "", 200);
  RC_HAS("\"versionNumber\": \"5\"");
  FILE *table = fopen("verification/pict/remote-config.tsv", "r");
  CHECK(table != NULL);
  char line[128];
  CHECK(fgets(line, sizeof(line), table) != NULL);
  unsigned rows = 0;
  while (fgets(line, sizeof(line), table)) {
    char ns[24], validate[8], match[16], path[96], query[32];
    CHECK(sscanf(line, "%23s %7s %15s", ns, validate, match) == 3);
    snprintf(path, sizeof(path), "/v1/projects/p/namespaces/%s/remoteConfig", ns);
    snprintf(query, sizeof(query), "validateOnly=%s", validate);
    RC_RUN("GET", path, "", "", 200);
    femu_slice_t before = reply.tag;
    bool stale = !strcmp(match, "stale"), missing = !strcmp(match, "missing");
    req.header_count = missing ? 0 : 1;
    req.headers[0].value = !strcmp(match, "exact") ? before : femu_slice_from_cstr(stale ? "stale" : "*");
    unsigned expected = missing ? 400 : stale ? 412 : 200;
    RC_RUN("PUT", path, query, doc, expected);
    RC_RUN("GET", path, "", "", 200);
    CHECK(femu_slice_eq(before, reply.tag) == (stale || missing || !strcmp(validate, "true")));
    rows++;
  }
  CHECK(rows >= 9);
  fclose(table);
  CHECK(femu_rc_copy(srv->remote_config,saved));
  femu_rc_clear(saved);
  RC_RUN("GET", base, "versionNumber=1", "", 200);
  RC_HAS("\"versionNumber\": \"1\"");
  req.header_count = 1;
  req.headers[0].value = femu_slice_from_cstr("*");
  RC_RUN("PUT", base, "", nulls, 200);
  RC_RUN("GET", base, "", "", 200);
  RC_HAS("\"valueType\": \"STRING\"");
  RC_HAS("\"p1\"");
  CHECK(!strstr((const char *)reply.body.ptr, ": null"));
  RC_RUN("PUT", base, "",
         "{\"parameters\":{\"empty\":{\"defaultValue\":{\"value\":null}},\"blank\":{\"defaultValue\":{\"useInAppDefault\":null}},"
         "\"local\":{\"defaultValue\":{\"useInAppDefault\":true}},\"literal\":{\"defaultValue\":{\"value\":\"kept\"}}}}", 200);
  RC_RUN("POST", "/v1/projects/p/namespaces/firebase:fetch", "", "{}", 200);
  RC_HAS("\"empty\": \"\"");
  RC_HAS("\"blank\": \"\"");
  RC_HAS("\"literal\": \"kept\"");
  CHECK(!strstr((const char *)reply.body.ptr, "\"local\""));
  femu_rc_destroy(srv);
  femu_arena_destroy(&srv->scratch_arena);
  free(srv);
#undef RC_RUN
#undef RC_HAS
}
