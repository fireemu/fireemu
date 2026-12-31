/* Coverage expansion tests for native/services/femu_auth_providers.c,
   native/services/femu_auth_default_idps.c, and uncovered paths in
   native/services/femu_auth_config.c. */

#include "femu_auth_artifact_settings.h"

#define FEMU_TEST_SUITES_COV_AUTH_PROVIDERS(X) \
  X(test_cov_auth_providers_oidc_crud_and_validation) \
  X(test_cov_auth_providers_default_idp_crud_and_pagination) \
  X(test_cov_auth_providers_tenants_and_authz) \
  X(test_cov_auth_providers_seeds) \
  X(test_cov_auth_config_admin_patch_and_validation) \
  X(test_cov_auth_config_client_seeds_and_artifacts)

/* Helper: invoke femu_auth_providers_route directly with explicit method, path, query, body, and owner flag. */
static uint16_t cov_ap_route(femu_services_t *svc,
                             femu_arena_t *arena,
                             const char *method,
                             const char *path,
                             const char *query,
                             const char *auth_hdr,
                             const char *body,
                             bool admin_bypass,
                             bool *out_handled,
                             femu_slice_t *out_body) {
  femu_http1_req_t req;
  memset(&req, 0, sizeof(req));
  req.method = femu_slice_from_cstr(method);
  req.path_raw = femu_slice_from_cstr(path);
  req.query_raw = femu_slice_from_cstr(query);
  req.body = femu_slice_from_cstr(body);
  if (auth_hdr != NULL) {
    req.headers[0].name = femu_slice_from_cstr("Authorization");
    req.headers[0].value = femu_slice_from_cstr(auth_hdr);
    req.header_count = 1U;
  }
  femu_rest_path_t rp;
  memset(&rp, 0, sizeof(rp));
  CHECK(femu_rest_split_and_decode_path(req.path_raw, arena, &rp) == FEMU_WIRE_OK);
  femu_qparams_t qp;
  memset(&qp, 0, sizeof(qp));
  if (req.query_raw.len > 0U) {
    femu_svc_parse_qparams(req.query_raw, arena, &qp);
  }
  uint16_t status = 0U;
  const char *reason = NULL;
  const char *ct = NULL;
  *out_body = femu_slice_from_bytes(NULL, 0U);
  *out_handled = femu_auth_providers_route(svc, &req, &rp, &qp, femu_slice_from_cstr("p1"), admin_bypass,
                                           femu_i128_from_sec_nanos(1700004000LL, 0U), arena, &status, &reason, &ct,
                                           out_body);
  return status;
}

static bool cov_ap_has(femu_slice_t body, const char *needle) {
  size_t nlen = strlen(needle);
  if (nlen == 0U) return true;
  if (body.ptr == NULL || body.len < nlen) return false;
  for (size_t i = 0U; i + nlen <= body.len; i++) {
    if (memcmp(body.ptr + i, needle, nlen) == 0) return true;
  }
  return false;
}

static bool cov_ap_eq(femu_slice_t body, const char *want) {
  size_t wlen = strlen(want);
  return body.len == wlen && (wlen == 0U || memcmp(body.ptr, want, wlen) == 0);
}

static bool cov_ap_store_put(femu_services_t *svc, const char *key, const char *val) {
  femu_cow_btree_t staged;
  femu_btree_fork_view(&svc->auth_store, &staged);
  bool ok = femu_btree_upsert(&staged, femu_slice_from_cstr(key), femu_slice_from_cstr(val), NULL) == FEMU_STORE_OK;
  if (ok) {
    femu_btree_adopt_fork(&svc->auth_store, &staged);
  } else {
    femu_btree_destroy(&staged);
  }
  return ok;
}

static bool cov_ap_parse_json(femu_arena_t *arena, const char *text, femu_json_val_t *out) {
  return femu_json_parse(femu_slice_from_cstr(text), arena, out) == FEMU_JSON_OK;
}

static FEMU_TEST_NOINLINE void test_cov_auth_providers_oidc_crud_and_validation(void) {
  /* Direct error-reply helpers in strict and emulator profiles. */
  {
    sac_env_t e;
    sac_open(&e, SAC_STRICT);
    uint16_t status = 0U;
    const char *reason = NULL;
    const char *ct = NULL;
    femu_slice_t body = femu_slice_from_bytes(NULL, 0U);
    CHECK(auth_idp_reply_v2(&e.arena, 400U, "bad msg", &status, &reason, &ct, &body));
    CHECK(status == 400U && strcmp(ct, "application/json") == 0 && cov_ap_has(body, "\"status\":\"INVALID_ARGUMENT\"") &&
          cov_ap_has(body, "\"message\":\"bad msg\""));
    CHECK(auth_idp_reply_v2(&e.arena, 404U, "missing", &status, &reason, &ct, &body));
    CHECK(status == 404U && cov_ap_has(body, "\"status\":\"NOT_FOUND\""));
    CHECK(auth_idp_reply_v2(&e.arena, 409U, "dup", &status, &reason, &ct, &body));
    CHECK(status == 409U && cov_ap_has(body, "\"status\":\"ALREADY_EXISTS\""));
    CHECK(auth_idp_reply_error(&e.svc, &e.arena, 404U, "CONFIGURATION_NOT_FOUND", &status, &reason, &ct, &body));
    CHECK(status == 404U && cov_ap_has(body, "CONFIGURATION_NOT_FOUND"));
    sac_close(&e);

    sac_open(&e, SAC_EMULATOR);
    CHECK(auth_idp_reply_error(&e.svc, &e.arena, 404U, "CONFIGURATION_NOT_FOUND", &status, &reason, &ct, &body));
    CHECK(status == 404U && cov_ap_has(body, "\"message\":\"NOT_FOUND\""));
    CHECK(auth_idp_reply_error(&e.svc, &e.arena, 409U, "ALREADY_EXISTS", &status, &reason, &ct, &body));
    CHECK(status == 409U && cov_ap_has(body, "ALREADY_EXISTS"));
    sac_close(&e);
  }

  /* Route matching edge cases, auth_idp_put_name project numbers, and full OIDC CRUD in strict mode. */
  {
    sac_env_t e;
    sat_open(&e, SAC_STRICT);
    bool handled = false;
    femu_slice_t body;
    /* Custom method, unknown collection, bad prefix, and unsupported HTTP method decline the route. */
    (void)cov_ap_route(&e.svc, &e.arena, "GET", "/identitytoolkit.googleapis.com/v2/projects/p1/oauthIdpConfigs:custom",
                       "", "Bearer owner", "", true, &handled, &body);
    CHECK(!handled);
    (void)cov_ap_route(&e.svc, &e.arena, "GET", "/identitytoolkit.googleapis.com/v2/projects/p1/unknownCollection",
                       "", "Bearer owner", "", true, &handled, &body);
    CHECK(!handled);
    (void)cov_ap_route(&e.svc, &e.arena, "GET", "/identitytoolkit.googleapis.com/v1/projects/p1/oauthIdpConfigs",
                       "", "Bearer owner", "", true, &handled, &body);
    CHECK(!handled);
    (void)cov_ap_route(&e.svc, &e.arena, "PUT", "/identitytoolkit.googleapis.com/v2/projects/p1/oauthIdpConfigs",
                       "", "Bearer owner", "{}", true, &handled, &body);
    CHECK(!handled);
    (void)cov_ap_route(&e.svc, &e.arena, "POST", "/identitytoolkit.googleapis.com/v2/projects/p1/oauthIdpConfigs/oidc.ab",
                       "", "Bearer owner", "{}", true, &handled, &body);
    CHECK(!handled);
    /* Non-matching project number falls back to project ID. */
    femu_profile_project_number_t other_num[1] = {{femu_slice_from_cstr("other"), 999999ULL}};
    e.svc.profile.auth_project_numbers = other_num;
    e.svc.profile.auth_project_number_count = 1U;
    /* Missing responseType defaults to idToken=true; null optional strings are accepted. */
    CHECK(cov_ap_route(&e.svc, &e.arena, "POST", "/v2/projects/p1/oauthIdpConfigs", "oauthIdpConfigId=oidc.def1",
                       "Bearer owner",
                       "{\"clientId\":\"cid\",\"issuer\":\"https://idp.example\",\"displayName\":null,"
                       "\"clientSecret\":null}",
                       true, &handled, &body) == 200U &&
          handled);
    CHECK(cov_ap_has(body, "projects/p1/oauthIdpConfigs/oidc.def1") && cov_ap_has(body, "\"responseType\":{\"idToken\":true}") &&
          !cov_ap_has(body, "displayName") && !cov_ap_has(body, "clientSecret"));

    /* Direct lookup via auth_oidc_config_get for present and missing IDs. */
    bool found = false;
    auth_oidc_config_t cfg;
    CHECK(auth_oidc_config_get(&e.svc, femu_slice_from_cstr("oidc.def1"), &e.arena, &found, &cfg));
    CHECK(found && !cfg.enabled && cfg.id_token && !cfg.code &&
          cov_ap_eq(cfg.client_id, "cid") && cov_ap_eq(cfg.issuer, "https://idp.example"));
    CHECK(auth_oidc_config_get(&e.svc, femu_slice_from_cstr("oidc.missing"), &e.arena, &found, &cfg) && !found);

    /* Switch project number to match p1 and confirm resource renaming. */
    femu_profile_project_number_t p1_num[1] = {{femu_slice_from_cstr("p1"), 123456789012ULL}};
    e.svc.profile.auth_project_numbers = p1_num;
    CHECK(sac_owner(&e, "GET", sa5_idp_path(&e, NULL, "oidc.def1"), "", "") == 200U &&
          sac_has(&e, "projects/123456789012/oauthIdpConfigs/oidc.def1"));

    /* Patch every supported mask path. */
    CHECK(sac_owner(&e, "PATCH", sa5_idp_path(&e, NULL, "oidc.def1"),
                    "updateMask=name,displayName,enabled,clientId,issuer,clientSecret",
                    "{\"displayName\":\"Disp\",\"enabled\":true,\"clientId\":\"cid2\","
                    "\"issuer\":\"https://idp2.example\",\"clientSecret\":\"sec2\"}") == 200U);
    CHECK(sac_has(&e, "\"displayName\":\"Disp\"") && sac_has(&e, "\"enabled\":true") &&
          sac_has(&e, "\"clientId\":\"cid2\"") && sac_has(&e, "\"issuer\":\"https://idp2.example\"") &&
          sac_has(&e, "\"clientSecret\":\"sec2\""));

    /* Patch whole responseType object (code flow) and clear displayName via null. */
    CHECK(sac_owner(&e, "PATCH", sa5_idp_path(&e, NULL, "oidc.def1"),
                    "updateMask=responseType,displayName",
                    "{\"responseType\":{\"code\":true,\"idToken\":false,\"token\":false},\"displayName\":null}") == 200U);
    CHECK(sac_has(&e, "\"responseType\":{\"code\":true}") && !sac_has(&e, "displayName"));

    /* Patch responseType with absent object resets to idToken=true; unmasked replacement requires an issuer. */
    CHECK(sac_owner(&e, "PATCH", sa5_idp_path(&e, NULL, "oidc.def1"),
                    "updateMask=responseType", "{}") == 200U &&
          sac_has(&e, "\"responseType\":{\"idToken\":true}"));
    CHECK(sac_owner(&e, "PATCH", sa5_idp_path(&e, NULL, "oidc.def1"), "", "{}") == 400U && sac_has(&e, "MISSING_ISSUER"));

    /* Patch responseType.token requires boolean and rejects true. */
    CHECK(sac_owner(&e, "PATCH", sa5_idp_path(&e, NULL, "oidc.def1"), "updateMask=responseType.token",
                    "{\"responseType\":{\"token\":false}}") == 200U);
    CHECK(sac_owner(&e, "PATCH", sa5_idp_path(&e, NULL, "oidc.def1"), "updateMask=responseType.token",
                    "{\"responseType\":{\"token\":true}}") == 400U);
    CHECK(sac_owner(&e, "PATCH", sa5_idp_path(&e, NULL, "oidc.def1"), "updateMask=responseType.token", "{}") == 400U);
    CHECK(sac_owner(&e, "PATCH", sa5_idp_path(&e, NULL, "oidc.def1"), "updateMask=responseType.idToken", "{}") == 400U);
    CHECK(sac_owner(&e, "PATCH", sa5_idp_path(&e, NULL, "oidc.def1"), "updateMask=responseType.code", "{}") == 400U);
    CHECK(sac_owner(&e, "PATCH", sa5_idp_path(&e, NULL, "oidc.def1"), "updateMask=issuer",
                    "{\"issuer\":\"not-a-url\"}") == 400U);
    CHECK(sac_owner(&e, "PATCH", sa5_idp_path(&e, NULL, "oidc.def1"), "updateMask=clientId",
                    "{\"clientId\":\"\"}") == 400U);
    CHECK(sac_owner(&e, "PATCH", sa5_idp_path(&e, NULL, "oidc.def1"), "updateMask=displayName", "not json") == 400U);
    CHECK(sac_owner(&e, "PATCH", sa5_idp_path(&e, NULL, "oidc.def1"), "updateMask=badField", "{}") == 200U);
    CHECK(sac_owner(&e, "PATCH", sa5_idp_path(&e, NULL, "bad"), "updateMask=displayName", "{}") == 400U);
    CHECK(sac_owner(&e, "GET", sa5_idp_path(&e, NULL, "bad"), "", "") == 400U);
    CHECK(sac_owner(&e, "DELETE", sa5_idp_path(&e, NULL, "bad"), "", "") == 400U);

    /* Non-object responseType and non-bool member on create are rejected. */
    CHECK(sac_owner(&e, "POST", sa5_idp_path(&e, NULL, NULL), "oauthIdpConfigId=oidc.badrt",
                    "{\"clientId\":\"c\",\"issuer\":\"https://a.example\",\"responseType\":[]}") == 400U);
    CHECK(sac_owner(&e, "POST", sa5_idp_path(&e, NULL, NULL), "oauthIdpConfigId=oidc.badrt2",
                    "{\"clientId\":\"c\",\"issuer\":\"https://a.example\",\"responseType\":{\"idToken\":\"yes\"}}") == 400U);
    CHECK(sac_owner(&e, "POST", sa5_idp_path(&e, NULL, NULL), "oauthIdpConfigId=oidc.badcl",
                    "{\"clientId\":42,\"issuer\":\"https://a.example\"}") == 400U);
    CHECK(sac_owner(&e, "POST", sa5_idp_path(&e, NULL, NULL), "oauthIdpConfigId=oidc.badiss",
                    "{\"clientId\":\"c\",\"issuer\":42}") == 400U);
    CHECK(sac_owner(&e, "POST", sa5_idp_path(&e, NULL, NULL), "oauthIdpConfigId=oidc.badsec",
                    "{\"clientId\":\"c\",\"issuer\":\"https://a.example\",\"clientSecret\":7}") == 400U);

    /* Direct store injection: the list follows the IDs, not the creation numbers, and skips a malformed entry. */
    CHECK(cov_ap_store_put(&e.svc, "oidc/oidc.malformed", "not-a-valid-record"));
    CHECK(cov_ap_store_put(&e.svc, "oidc/oidc.early0",
                           "00000000000000000000 {\"enabled\":false,\"clientId\":\"ce\",\"issuer\":\"https://e.example\","
                           "\"idToken\":true,\"code\":false,\"token\":false}"));
    CHECK(sac_owner(&e, "GET", sa5_idp_path(&e, NULL, NULL), "pageSize=+2", "") == 200U);
    CHECK(sac_has(&e, "oidc.early0") && !sac_has(&e, "oidc.malformed"));
    const char *pstr = sa2_cstr(&e.arena, e.c.body);
    CHECK(strstr(pstr, "oidc.def1") < strstr(pstr, "oidc.early0"));

    /* Delete cleans up; second delete returns 404. */
    CHECK(sac_owner(&e, "DELETE", sa5_idp_path(&e, NULL, "oidc.def1"), "", "") == 200U && sac_body_is(&e, "{}"));
    CHECK(sac_owner(&e, "DELETE", sa5_idp_path(&e, NULL, "oidc.def1"), "", "") == 404U);

    /* Create 25 configs to exercise list buffer growth, plus pageSize clamping and non-numeric fallback. */
    for (int i = 0; i < 25; i++) {
      const char *id = sa5_fmt(&e, "oidc.p%02d", i);
      CHECK(sac_owner(&e, "POST", sa5_idp_path(&e, NULL, NULL), sa5_fmt(&e, "oauthIdpConfigId=%s", id),
                      "{\"clientId\":\"c\",\"issuer\":\"https://a.example\"}") == 200U);
    }
    CHECK(sac_owner(&e, "GET", sa5_idp_path(&e, NULL, NULL), "pageSize=5000", "") == 200U &&
          sac_has(&e, "oidc.p24") && !sac_has(&e, "nextPageToken"));
    CHECK(sac_owner(&e, "GET", sa5_idp_path(&e, NULL, NULL), "pageSize=abc", "") == 200U &&
          sac_has(&e, "oidc.p00") && sac_has(&e, "nextPageToken"));
    CHECK(sac_owner(&e, "GET", sa5_idp_path(&e, NULL, NULL), "pageSize=5&pageToken=oidc.p05", "") == 200U &&
          sac_has(&e, "oidc.p06") && sac_has(&e, "oidc.p10") && sac_has(&e, "\"nextPageToken\":\"oidc.p10\""));
    sac_close(&e);
  }

  /* Emulator mode: http issuer allowed, duplicate returns 409 ALREADY_EXISTS, all booleans rendered. */
  {
    sac_env_t e;
    sac_open(&e, SAC_EMULATOR);
    bool handled = false;
    femu_slice_t body;
    /* defaultSupportedIdps route is declined in emulator profile. */
    (void)cov_ap_route(&e.svc, &e.arena, "GET", "/identitytoolkit.googleapis.com/admin/v2/defaultSupportedIdps",
                       "", "Bearer owner", "", true, &handled, &body);
    CHECK(!handled);
    CHECK(sac_owner(&e, "GET", sa5_idp_path(&e, NULL, NULL), "", "") == 200U &&
          sac_body_is(&e, "{\"oauthIdpConfigs\":[]}"));
    CHECK(sac_owner(&e, "POST", sa5_idp_path(&e, NULL, NULL), "oauthIdpConfigId=oidc.emu1",
                    "{\"clientId\":\"c\",\"issuer\":\"http://localhost:8080/oidc\",\"enabled\":false}") == 200U);
    CHECK(sac_has(&e, "\"enabled\":false") && sac_has(&e, "\"idToken\":true") &&
          sac_has(&e, "\"code\":false") && sac_has(&e, "\"token\":false"));
    CHECK(sac_owner(&e, "POST", sa5_idp_path(&e, NULL, NULL), "oauthIdpConfigId=oidc.emu1",
                    "{\"clientId\":\"c\",\"issuer\":\"https://a.example\"}") == 409U &&
          sac_has(&e, "ALREADY_EXISTS"));
    CHECK(sac_owner(&e, "PATCH", sa5_idp_path(&e, NULL, "oidc.emu1"), "updateMask=name", "{}") == 200U);
    CHECK(sac_owner(&e, "PATCH", sa5_idp_path(&e, NULL, "oidc.emu1"), "updateMask=bogus", "{}") == 400U);
    sac_close(&e);
  }
}

static FEMU_TEST_NOINLINE void test_cov_auth_providers_default_idp_crud_and_pagination(void) {
  /* Strict profile: full CRUD, all patch masks, appleSignInConfig validation, growth, out-of-order seq. */
  {
    sac_env_t e;
    sat_open(&e, SAC_STRICT);
    CHECK(sac_owner(&e, "POST", sa5_didp_path(&e, NULL, NULL), "idpId=apple.com",
                    "{\"enabled\":true,\"clientId\":\"aid\",\"clientSecret\":\"asec\","
                    "\"appleSignInConfig\":{\"bundleIds\":[\"com.example.app\"],\"codeFlowConfig\":{\"teamId\":\"T1\"}}}") == 200U);
    CHECK(sac_has(&e, "\"appleSignInConfig\"") && sac_has(&e, "\"clientId\":\"aid\"") &&
          sac_has(&e, "\"clientSecret\":\"asec\""));

    /* Patch name (no-op), clientId clear, clientSecret keep, appleSignInConfig clear via null. */
    CHECK(sac_owner(&e, "PATCH", sa5_didp_path(&e, NULL, "apple.com"),
                    "updateMask=name,clientId,appleSignInConfig",
                    "{\"appleSignInConfig\":null}") == 200U);
    CHECK(!sac_has(&e, "clientId") && !sac_has(&e, "appleSignInConfig") && sac_has(&e, "\"clientSecret\":\"asec\""));

    /* Patch appleSignInConfig back in and test nested mask. */
    CHECK(sac_owner(&e, "PATCH", sa5_didp_path(&e, NULL, "apple.com"),
                    "updateMask=appleSignInConfig.bundleIds",
                    "{\"appleSignInConfig\":{\"bundleIds\":[\"com.example.two\"]}}") == 200U);
    CHECK(sac_has(&e, "com.example.two"));

    /* Overlong appleSignInConfig (>4096 bytes) is rejected. */
    char big_bundle[4200];
    memset(big_bundle, 'a', sizeof(big_bundle) - 1U);
    big_bundle[sizeof(big_bundle) - 1U] = '\0';
    CHECK(sac_owner(&e, "POST", sa5_didp_path(&e, NULL, NULL), "idpId=gc.apple.com",
                    sa5_fmt(&e, "{\"appleSignInConfig\":{\"bundleIds\":[\"%s\"]}}", big_bundle)) == 400U);

    /* Unsupported HTTP method declined by router. */
    bool handled = false;
    femu_slice_t body;
    (void)cov_ap_route(&e.svc, &e.arena, "PUT", sa5_didp_path(&e, NULL, "apple.com"), "", "Bearer owner", "{}",
                       true, &handled, &body);
    CHECK(!handled);

    /* Invalid ID length > 128 rejected. */
    char long_id[140];
    memset(long_id, 'x', sizeof(long_id) - 1U);
    long_id[sizeof(long_id) - 1U] = '\0';
    CHECK(sac_owner(&e, "POST", sa5_didp_path(&e, NULL, NULL), sa5_fmt(&e, "idpId=%s", long_id), "{}") == 400U);
    CHECK(sac_owner(&e, "GET", sa5_didp_path(&e, NULL, long_id), "", "") == 400U);

    /* Out-of-order seq and malformed record skipped. */
    CHECK(cov_ap_store_put(&e.svc, "didp/corrupt.com", "garbage"));
    CHECK(cov_ap_store_put(&e.svc, "didp/first.com", "00000000000000000000 {\"enabled\":false,\"clientId\":\"fc\"}"));
    CHECK(sac_owner(&e, "GET", sa5_didp_path(&e, NULL, NULL), "pageSize=+2", "") == 200U);
    CHECK(sac_has(&e, "first.com") && !sac_has(&e, "corrupt.com"));
    const char *pstr = sa2_cstr(&e.arena, e.c.body);
    CHECK(strstr(pstr, "first.com") < strstr(pstr, "apple.com"));

    /* Grow list beyond initial capacity (25 items) and verify pagination. */
    e.svc.profile.kind = FEMU_PROFILE_EMULATOR;
    CHECK(sac_owner(&e, "POST", sa5_didp_path(&e, NULL, NULL), "idpId=a%2Fb", "{\"clientId\":\"client\"}") == 400U);
    for (int i = 0; i < 25; i++) {
      const char *id = sa5_fmt(&e, "idp%02d.example", i);
      CHECK(sac_owner(&e, "POST", sa5_didp_path(&e, NULL, NULL), sa5_fmt(&e, "idpId=%s", id),
                      "{\"enabled\":true}") == 200U);
    }
    e.svc.profile.kind = FEMU_PROFILE_STRICT;
    CHECK(sac_owner(&e, "GET", sa5_didp_path(&e, NULL, NULL), "pageSize=0", "") == 200U &&
          sac_has(&e, "\"nextPageToken\":\"first.com\""));
    CHECK(sac_owner(&e, "GET", sa5_didp_path(&e, NULL, NULL), "pageSize=5000", "") == 200U &&
          sac_has(&e, "idp24.example") && !sac_has(&e, "nextPageToken"));
    CHECK(sac_owner(&e, "GET", sa5_didp_path(&e, NULL, NULL), "pageSize=3&pageToken=idp02.example", "") == 200U &&
          sac_has(&e, "idp03.example") && sac_has(&e, "idp05.example") && sac_has(&e, "\"nextPageToken\":\"idp05.example\""));

    /* Patch and delete not found. */
    CHECK(sac_owner(&e, "PATCH", sa5_didp_path(&e, NULL, "missing.com"), "updateMask=enabled",
                    "{\"enabled\":true}") == 404U);
    CHECK(sac_owner(&e, "DELETE", sa5_didp_path(&e, NULL, "missing.com"), "", "") == 404U);
    CHECK(sac_owner(&e, "DELETE", sa5_didp_path(&e, NULL, "apple.com"), "", "") == 200U && sac_body_is(&e, "{}"));
    sac_close(&e);
  }

  /* Emulator profile: empty list renders array; enabled=false is preserved. */
  {
    sac_env_t e;
    sac_open(&e, SAC_EMULATOR);
    CHECK(sac_owner(&e, "GET", sa5_didp_path(&e, NULL, NULL), "", "") == 200U &&
          sac_body_is(&e, "{\"defaultSupportedIdpConfigs\":[]}"));
    CHECK(sac_owner(&e, "POST", sa5_didp_path(&e, NULL, NULL), "idpId=google.com",
                    "{\"enabled\":false,\"clientId\":\"gc\"}") == 200U);
    CHECK(sac_has(&e, "\"enabled\":false") && sac_has(&e, "\"clientId\":\"gc\""));
    CHECK(sac_owner(&e, "PATCH", sa5_didp_path(&e, NULL, "google.com"), "updateMask=enabled",
                    "{\"enabled\":true}") == 200U && sac_has(&e, "\"enabled\":true"));
    CHECK(sac_owner(&e, "DELETE", sa5_didp_path(&e, NULL, "google.com"), "", "") == 200U);
    CHECK(sac_owner(&e, "GET", sa5_didp_path(&e, NULL, NULL), "", "") == 200U &&
          sac_body_is(&e, "{\"defaultSupportedIdpConfigs\":[]}"));
    sac_close(&e);
  }
}

static uint16_t cov_ap_dispatch(sac_env_t *e, const char *method, const char *path, const char *query,
                                const char *auth, const char *body) {
  femu_http1_req_t req;
  memset(&req, 0, sizeof(req));
  req.method = femu_slice_from_cstr(method);
  req.path_raw = femu_slice_from_cstr(path);
  req.query_raw = femu_slice_from_cstr(query != NULL ? query : "");
  if (auth != NULL) {
    req.headers[0].name = femu_slice_from_cstr("Authorization");
    req.headers[0].value = femu_slice_from_cstr(auth);
    req.header_count = 1U;
  }
  req.body = femu_slice_from_cstr(body);
  uint16_t st = 500U;
  const char *rsn = NULL, *ct = NULL;
  bool ok = femu_services_dispatch_http1(&e->svc, &req, femu_slice_from_cstr("p1"), e->c.now, &e->arena,
                                         &st, &rsn, &ct, e->c.xh, &e->c.xhc, &e->c.body);
  if (!ok) fprintf(stderr, "UNHANDLED %s %s?%s auth=%s\n", method, path, query ? query : "", auth ? auth : "(none)");
  CHECK(ok);
  return st;
}

static FEMU_TEST_NOINLINE void test_cov_auth_providers_tenants_and_authz(void) {
  sac_env_t e;
  sat_open(&e, SAC_STRICT);
  const char *t1 = sat_create(&e, "{\"displayName\":\"iso-one\"}");
  const char *t2 = sat_create(&e, "{\"displayName\":\"iso-two\"}");

  /* Authorization refusals: no header/no key -> 403, key only -> 400, wrong bearer -> 401. */
  CHECK(cov_ap_dispatch(&e, "GET", sa5_idp_path(&e, t1, NULL), "", NULL, "") == 403U);
  CHECK(cov_ap_dispatch(&e, "GET", sa5_idp_path(&e, t1, NULL), "key=fake-api-key", NULL, "") == 400U);
  CHECK(cov_ap_dispatch(&e, "GET", sa5_idp_path(&e, t1, NULL), "", "Bearer wrong", "") == 401U);
  /* Project-scoped and tenant-scoped admin/v2 defaultSupportedIdpConfigs refusals. */
  CHECK(cov_ap_dispatch(&e, "GET", sa5_didp_path(&e, NULL, NULL), "", NULL, "") == 403U);
  CHECK(cov_ap_dispatch(&e, "GET", sa5_didp_path(&e, NULL, NULL), "key=fake-api-key", NULL, "") == 400U);
  CHECK(cov_ap_dispatch(&e, "GET", sa5_didp_path(&e, NULL, NULL), "", "Bearer wrong", "") == 401U);
  CHECK(cov_ap_dispatch(&e, "GET", sa5_didp_path(&e, t1, NULL), "", NULL, "") == 403U);
  CHECK(cov_ap_dispatch(&e, "GET", sa5_didp_path(&e, t1, NULL), "key=fake-api-key", NULL, "") == 400U);
  CHECK(cov_ap_dispatch(&e, "GET", sa5_didp_path(&e, t1, NULL), "", "Bearer wrong", "") == 401U);
  {
    bool h = false;
    femu_slice_t b;
    CHECK(cov_ap_route(&e.svc, &e.arena, "GET", "/identitytoolkit.googleapis.com/admin/v2/defaultSupportedIdps",
                       "", NULL, "", false, &h, &b) == 403U && h);
    CHECK(cov_ap_route(&e.svc, &e.arena, "GET", "/identitytoolkit.googleapis.com/admin/v2/defaultSupportedIdps",
                       "", "Bearer wrong", "", false, &h, &b) == 401U && h);
  }

  /* Raw tenant path for inboundSamlConfigs without owner -> refusal; with unknown tenant -> 404. */
  bool handled = false;
  femu_slice_t body;
  CHECK(cov_ap_route(&e.svc, &e.arena, "GET",
                     "/identitytoolkit.googleapis.com/v2/projects/p1/tenants/no-such-tenant/inboundSamlConfigs",
                     "", NULL, "", false, &handled, &body) == 403U &&
        handled);
  CHECK(cov_ap_route(&e.svc, &e.arena, "GET",
                     "/identitytoolkit.googleapis.com/v2/projects/p1/tenants/no-such-tenant/inboundSamlConfigs",
                     "", "Bearer owner", "", true, &handled, &body) == 404U &&
        handled && cov_ap_has(body, "CONFIGURATION_NOT_FOUND"));
  /* Wrong project on inboundSamlConfigs returns INVALID_PROJECT_ID. */
  CHECK(cov_ap_route(&e.svc, &e.arena, "GET",
                     "/identitytoolkit.googleapis.com/v2/projects/wrong-proj/inboundSamlConfigs",
                     "", "Bearer owner", "", true, &handled, &body) == 400U &&
        handled && cov_ap_has(body, "INVALID_PROJECT_ID"));

  /* Create same OIDC and default IdP IDs in project, t1, and t2 with distinct clientIds. */
  CHECK(sac_owner(&e, "POST", sa5_idp_path(&e, NULL, NULL), "oauthIdpConfigId=oidc.shared",
                  "{\"clientId\":\"proj-c\",\"issuer\":\"https://p.example\"}") == 200U);
  CHECK(sac_owner(&e, "POST", sa5_idp_path(&e, t1, NULL), "oauthIdpConfigId=oidc.shared",
                  "{\"clientId\":\"t1-c\",\"issuer\":\"https://t1.example\"}") == 200U);
  CHECK(sac_owner(&e, "POST", sa5_idp_path(&e, t2, NULL), "oauthIdpConfigId=oidc.shared",
                  "{\"clientId\":\"t2-c\",\"issuer\":\"https://t2.example\"}") == 200U);
  CHECK(sac_owner(&e, "POST", sa5_didp_path(&e, NULL, NULL), "idpId=google.com", "{\"clientId\":\"dp\"}") == 200U);
  CHECK(sac_owner(&e, "POST", sa5_didp_path(&e, t1, NULL), "idpId=google.com", "{\"clientId\":\"dt1\"}") == 200U);
  CHECK(sac_owner(&e, "POST", sa5_didp_path(&e, t2, NULL), "idpId=google.com", "{\"clientId\":\"dt2\"}") == 200U);

  /* Patching and deleting in t1 never touches project or t2. */
  CHECK(sac_owner(&e, "PATCH", sa5_idp_path(&e, t1, "oidc.shared"), "updateMask=clientId",
                  "{\"clientId\":\"t1-c-new\"}") == 200U);
  CHECK(sac_owner(&e, "PATCH", sa5_didp_path(&e, t1, "google.com"), "updateMask=clientId",
                  "{\"clientId\":\"dt1-new\"}") == 200U);
  CHECK(sac_owner(&e, "GET", sa5_idp_path(&e, NULL, "oidc.shared"), "", "") == 200U && sac_has(&e, "\"proj-c\""));
  CHECK(sac_owner(&e, "GET", sa5_idp_path(&e, t1, "oidc.shared"), "", "") == 200U && sac_has(&e, "\"t1-c-new\""));
  CHECK(sac_owner(&e, "GET", sa5_idp_path(&e, t2, "oidc.shared"), "", "") == 200U && sac_has(&e, "\"t2-c\""));
  CHECK(sac_owner(&e, "GET", sa5_didp_path(&e, NULL, "google.com"), "", "") == 200U && sac_has(&e, "\"dp\""));
  CHECK(sac_owner(&e, "GET", sa5_didp_path(&e, t1, "google.com"), "", "") == 200U && sac_has(&e, "\"dt1-new\""));
  CHECK(sac_owner(&e, "GET", sa5_didp_path(&e, t2, "google.com"), "", "") == 200U && sac_has(&e, "\"dt2\""));
  CHECK(sac_owner(&e, "DELETE", sa5_idp_path(&e, t1, "oidc.shared"), "", "") == 200U);
  CHECK(sac_owner(&e, "DELETE", sa5_didp_path(&e, t1, "google.com"), "", "") == 200U);
  CHECK(sac_owner(&e, "GET", sa5_idp_path(&e, NULL, "oidc.shared"), "", "") == 200U);
  CHECK(sac_owner(&e, "GET", sa5_idp_path(&e, t2, "oidc.shared"), "", "") == 200U);
  CHECK(sac_owner(&e, "GET", sa5_didp_path(&e, t2, "google.com"), "", "") == 200U);

  /* Copy and drop helpers for OIDC + default IdP records preserve unrelated keys. */
  CHECK(cov_ap_store_put(&e.svc, "keep/me", "stay"));
  femu_cow_btree_t copy_tree;
  femu_btree_init(&copy_tree);
  CHECK(auth_oidc_and_didp_config_copy(&e.svc.auth_store, &copy_tree));
  femu_slice_t got;
  CHECK(femu_btree_get(&copy_tree, femu_slice_from_cstr("oidc/oidc.shared"), &got));
  CHECK(femu_btree_get(&copy_tree, femu_slice_from_cstr("didp/google.com"), &got));
  CHECK(femu_btree_get(&copy_tree, femu_slice_from_cstr("oidcseq"), &got));
  CHECK(femu_btree_get(&copy_tree, femu_slice_from_cstr("didpseq"), &got));
  CHECK(!femu_btree_get(&copy_tree, femu_slice_from_cstr("keep/me"), &got));
  CHECK(auth_oidc_and_didp_config_drop(&copy_tree));
  CHECK(!femu_btree_get(&copy_tree, femu_slice_from_cstr("oidc/oidc.shared"), &got));
  CHECK(!femu_btree_get(&copy_tree, femu_slice_from_cstr("didp/google.com"), &got));
  CHECK(!femu_btree_get(&copy_tree, femu_slice_from_cstr("oidcseq"), &got));
  CHECK(!femu_btree_get(&copy_tree, femu_slice_from_cstr("didpseq"), &got));
  femu_btree_destroy(&copy_tree);

  sac_close(&e);
}

static FEMU_TEST_NOINLINE void test_cov_auth_providers_seeds(void) {
  femu_arena_t out_arena, scratch;
  CHECK(femu_arena_init(&out_arena, 2U * 1024U * 1024U));
  CHECK(femu_arena_init(&scratch, 2U * 1024U * 1024U));
  femu_profile_t prof;
  char err[512];
  femu_json_val_t v;

  /* NULL and JSON null clear flags and succeed. */
  memset(&prof, 0, sizeof(prof));
  prof.auth_provider_oidc_present = true;
  prof.auth_provider_saml_present = true;
  CHECK(femu_auth_parse_provider_seeds(NULL, true, &out_arena, &scratch, &prof, err, sizeof(err)));
  CHECK(!prof.auth_provider_oidc_present && !prof.auth_provider_saml_present);
  CHECK(cov_ap_parse_json(&scratch, "null", &v));
  CHECK(femu_auth_parse_provider_seeds(&v, true, &out_arena, &scratch, &prof, err, sizeof(err)));

  /* Non-object refused. */
  CHECK(cov_ap_parse_json(&scratch, "[]", &v));
  CHECK(!femu_auth_parse_provider_seeds(&v, true, &out_arena, &scratch, &prof, err, sizeof(err)));
  CHECK(strstr(err, "must be an object") != NULL);

  /* Unknown key refused (plain and requiring debug quoting). */
  CHECK(cov_ap_parse_json(&scratch, "{\"anonymous\":[]}", &v));
  CHECK(!femu_auth_parse_provider_seeds(&v, true, &out_arena, &scratch, &prof, err, sizeof(err)));
  CHECK(strstr(err, "unknown config key auth.providers.") != NULL);
  CHECK(cov_ap_parse_json(&scratch, "{\"bad\\nkey\":[]}", &v));
  CHECK(!femu_auth_parse_provider_seeds(&v, true, &out_arena, &scratch, &prof, err, sizeof(err)));
  CHECK(strstr(err, "unknown config key auth.providers.") != NULL);

  /* Non-array oidc/saml refused. */
  CHECK(cov_ap_parse_json(&scratch, "{\"oidc\":{}}", &v));
  CHECK(!femu_auth_parse_provider_seeds(&v, true, &out_arena, &scratch, &prof, err, sizeof(err)));
  CHECK(strstr(err, "auth.providers.oidc must be an array") != NULL);
  CHECK(cov_ap_parse_json(&scratch, "{\"saml\":42}", &v));
  CHECK(!femu_auth_parse_provider_seeds(&v, true, &out_arena, &scratch, &prof, err, sizeof(err)));
  CHECK(strstr(err, "auth.providers.saml must be an array") != NULL);

  /* Missing/non-string/full-resource name refused. */
  CHECK(cov_ap_parse_json(&scratch, "{\"oidc\":[{\"clientId\":\"c\",\"issuer\":\"https://a.example\"}]}", &v));
  CHECK(!femu_auth_parse_provider_seeds(&v, true, &out_arena, &scratch, &prof, err, sizeof(err)));
  CHECK(strstr(err, "provider id form") != NULL);
  CHECK(cov_ap_parse_json(&scratch, "{\"oidc\":[{\"name\":\"projects/p/oauthIdpConfigs/oidc.a\"}]}", &v));
  CHECK(!femu_auth_parse_provider_seeds(&v, true, &out_arena, &scratch, &prof, err, sizeof(err)));
  CHECK(strstr(err, "not a full resource name") != NULL);

  /* Invalid OIDC entries (including space requiring percent-encoding and duplicate ID). */
  CHECK(cov_ap_parse_json(&scratch,
                          "{\"oidc\":[{\"name\":\"oidc.bad id\",\"clientId\":\"c\",\"issuer\":\"https://a.example\"}]}",
                          &v));
  CHECK(!femu_auth_parse_provider_seeds(&v, true, &out_arena, &scratch, &prof, err, sizeof(err)));
  CHECK(strstr(err, "INVALID_CONFIG_ID") != NULL);
  CHECK(cov_ap_parse_json(&scratch, "{\"oidc\":[{\"name\":\"oidc.miss\",\"issuer\":\"https://a.example\"}]}", &v));
  CHECK(!femu_auth_parse_provider_seeds(&v, true, &out_arena, &scratch, &prof, err, sizeof(err)));
  CHECK(strstr(err, "MISSING_OAUTH_CLIENT_ID") != NULL);
  CHECK(cov_ap_parse_json(&scratch,
                          "{\"oidc\":[{\"name\":\"oidc.dup\",\"clientId\":\"c\",\"issuer\":\"https://a.example\"},"
                          "{\"name\":\"oidc.dup\",\"clientId\":\"c\",\"issuer\":\"https://a.example\"}]}",
                          &v));
  CHECK(!femu_auth_parse_provider_seeds(&v, true, &out_arena, &scratch, &prof, err, sizeof(err)));
  CHECK(strstr(err, "CONFIGURATION_EXISTS") != NULL);

  /* Invalid SAML entry. */
  CHECK(cov_ap_parse_json(&scratch, "{\"saml\":[{\"name\":\"saml.bad\"}]}", &v));
  CHECK(!femu_auth_parse_provider_seeds(&v, true, &out_arena, &scratch, &prof, err, sizeof(err)));
  CHECK(strstr(err, "auth.providers.saml[0]") != NULL);

  /* Valid OIDC + SAML seeds (with and without displayName/clientSecret/signRequest, multiple certs). */
  const char *valid_json =
      "{\"oidc\":["
      "{\"name\":\"oidc.full\",\"displayName\":\"Full\",\"enabled\":true,\"clientId\":\"cf\","
      "\"issuer\":\"https://full.example\",\"clientSecret\":\"sf\",\"responseType\":{\"code\":true,\"idToken\":false}},"
      "{\"name\":\"oidc.min\",\"clientId\":\"cm\",\"issuer\":\"https://min.example\"}"
      "],\"saml\":["
      "{\"name\":\"saml.full\",\"displayName\":\"Saml\",\"enabled\":true,"
      "\"idpConfig\":{\"idpEntityId\":\"ent1\",\"ssoUrl\":\"https://idp.example/sso\",\"signRequest\":true,"
      "\"idpCertificates\":[{\"x509Certificate\":\"cert1\"},{\"x509Certificate\":\"cert2\"}]},"
      "\"spConfig\":{\"spEntityId\":\"sp1\",\"callbackUri\":\"https://app.example/cb\"}},"
      "{\"name\":\"saml.min\","
      "\"idpConfig\":{\"idpEntityId\":\"ent2\",\"ssoUrl\":\"https://idp2.example/sso\","
      "\"idpCertificates\":[{\"x509Certificate\":\"certA\"}]},"
      "\"spConfig\":{\"spEntityId\":\"sp2\",\"callbackUri\":\"https://app2.example/cb\"}}"
      "]}";
  CHECK(cov_ap_parse_json(&scratch, valid_json, &v));
  CHECK(femu_auth_parse_provider_seeds(&v, true, &out_arena, &scratch, &prof, err, sizeof(err)));
  CHECK(prof.auth_provider_oidc_present && prof.auth_provider_oidc_count == 2U);
  CHECK(prof.auth_provider_saml_present && prof.auth_provider_saml_count == 2U);
  CHECK(cov_ap_has(prof.auth_provider_oidc_seeds[0].show_json, "\"clientSecret\":\"[redacted]\"") &&
        cov_ap_has(prof.auth_provider_oidc_seeds[0].show_json, "\"displayName\":\"Full\""));
  CHECK(cov_ap_has(prof.auth_provider_oidc_seeds[1].show_json, "\"displayName\":null"));
  CHECK(cov_ap_has(prof.auth_provider_saml_seeds[0].show_json, "\"signRequest\":true") &&
        cov_ap_has(prof.auth_provider_saml_seeds[0].show_json, "cert2"));
  CHECK(cov_ap_has(prof.auth_provider_saml_seeds[1].show_json, "\"displayName\":null") &&
        cov_ap_has(prof.auth_provider_saml_seeds[1].show_json, "\"signRequest\":false"));

  /* Exercise femu_auth_seed_providers: NULL args, no-op, replacing pre-existing rows (with clear growth). */
  sac_env_t e;
  sac_open(&e, SAC_STRICT);
  CHECK(!femu_auth_seed_providers(NULL, &e.svc.auth_store, &e.arena));
  CHECK(!femu_auth_seed_providers(&e.svc, NULL, &e.arena));
  CHECK(!femu_auth_seed_providers(&e.svc, &e.svc.auth_store, NULL));
  CHECK(femu_auth_seed_providers(&e.svc, &e.svc.auth_store, &e.arena)); /* neither flag set -> true */

  for (int i = 0; i < 20; i++) {
    CHECK(cov_ap_store_put(&e.svc, sa5_fmt(&e, "oidc/oidc.old%02d", i),
                           "00000000000000000001 {\"enabled\":false,\"clientId\":\"o\",\"issuer\":\"https://o.example\"}"));
    CHECK(cov_ap_store_put(&e.svc, sa5_fmt(&e, "saml/saml.old%02d", i), "stale"));
  }
  CHECK(cov_ap_store_put(&e.svc, "oidcseq", "99"));
  CHECK(cov_ap_store_put(&e.svc, "samlseq", "99"));

  e.svc.profile.auth_provider_oidc_present = true;
  e.svc.profile.auth_provider_oidc_seeds = prof.auth_provider_oidc_seeds;
  e.svc.profile.auth_provider_oidc_count = prof.auth_provider_oidc_count;
  e.svc.profile.auth_provider_saml_present = true;
  e.svc.profile.auth_provider_saml_seeds = prof.auth_provider_saml_seeds;
  e.svc.profile.auth_provider_saml_count = prof.auth_provider_saml_count;
  CHECK(femu_auth_seed_providers(&e.svc, &e.svc.auth_store, &e.arena));
  femu_slice_t got;
  CHECK(!femu_btree_get(&e.svc.auth_store, femu_slice_from_cstr("oidc/oidc.old00"), &got));
  CHECK(!femu_btree_get(&e.svc.auth_store, femu_slice_from_cstr("saml/saml.old00"), &got));
  CHECK(femu_btree_get(&e.svc.auth_store, femu_slice_from_cstr("oidc/oidc.full"), &got));
  CHECK(femu_btree_get(&e.svc.auth_store, femu_slice_from_cstr("saml/saml.full"), &got));

  /* Empty seed arrays clear existing entries. */
  CHECK(cov_ap_parse_json(&scratch, "{\"oidc\":[],\"saml\":[]}", &v));
  CHECK(femu_auth_parse_provider_seeds(&v, false, &out_arena, &scratch, &prof, err, sizeof(err)));
  e.svc.profile.auth_provider_oidc_seeds = prof.auth_provider_oidc_seeds;
  e.svc.profile.auth_provider_oidc_count = 0U;
  e.svc.profile.auth_provider_saml_seeds = prof.auth_provider_saml_seeds;
  e.svc.profile.auth_provider_saml_count = 0U;
  CHECK(femu_auth_seed_providers(&e.svc, &e.svc.auth_store, &e.arena));
  CHECK(!femu_btree_get(&e.svc.auth_store, femu_slice_from_cstr("oidc/oidc.full"), &got));
  CHECK(!femu_btree_get(&e.svc.auth_store, femu_slice_from_cstr("saml/saml.full"), &got));

  /* Invalid seed during femu_auth_seed_providers fails without committing changes. */
  CHECK(cov_ap_store_put(&e.svc, "oidc/oidc.keep",
                         "00000000000000000001 {\"enabled\":true,\"clientId\":\"k\",\"issuer\":\"https://k.example\"}"));
  femu_auth_provider_seed_t bad_seed = {
      femu_slice_from_cstr("oidc.bad"), femu_slice_from_cstr("{}"), femu_slice_from_cstr("{}")};
  e.svc.profile.auth_provider_oidc_present = true;
  e.svc.profile.auth_provider_oidc_seeds = &bad_seed;
  e.svc.profile.auth_provider_oidc_count = 1U;
  e.svc.profile.auth_provider_saml_present = false;
  CHECK(!femu_auth_seed_providers(&e.svc, &e.svc.auth_store, &e.arena));
  CHECK(femu_btree_get(&e.svc.auth_store, femu_slice_from_cstr("oidc/oidc.keep"), &got));

  sac_close(&e);
  femu_arena_destroy(&scratch);
  femu_arena_destroy(&out_arena);
}

static FEMU_TEST_NOINLINE void test_cov_auth_config_admin_patch_and_validation(void) {
  static const char kCfg[] = "/identitytoolkit.googleapis.com/admin/v2/projects/p1/config";
  sac_env_t e;
  sac_open(&e, SAC_STRICT);

  /* Admin guard refusals: missing auth (403), key only (400), wrong bearer (401), foreign Origin (403),
     wrong method (404 page), wrong project (400). */
  CHECK(sac_req(&e, "GET", kCfg, "", NULL, "") == 403U);
  CHECK(sac_req(&e, "GET", kCfg, "key=fake", NULL, "") == 400U);
  CHECK(sac_req(&e, "GET", kCfg, "", "Bearer bad", "") == 401U);
  CHECK(sac_owner(&e, "DELETE", kCfg, "", "") == 404U);
  CHECK(sac_owner(&e, "GET", "/identitytoolkit.googleapis.com/admin/v2/projects/other/config", "", "") == 400U);
  {
    femu_http_header_t h[2] = {
        {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")},
        {femu_slice_from_cstr("Origin"), femu_slice_from_cstr("https://evil.example")},
    };
    femu_slice_t out_body;
    CHECK(m6_dispatch_req(&e.svc, &e.arena, e.c.now, "GET", kCfg, "", h, 2U, femu_slice_from_cstr(""),
                          e.c.xh, &e.c.xhc, &out_body) == 403U);
  }

  /* Malformed JSON body and bad updateMask (duplicate param, invalid syntax). */
  CHECK(sac_owner(&e, "PATCH", kCfg, "updateMask=signIn", "{bad") == 400U);
  CHECK(sac_owner(&e, "PATCH", kCfg, "updateMask=signIn&updateMask=mfa", "{}") == 400U);
  CHECK(sac_owner(&e, "PATCH", kCfg, "updateMask=..bad", "{}") == 400U);

  /* Sign-in subfields, authorizedDomains, multiTenant, client.permissions, emailPrivacyConfig, monitoring. */
  CHECK(sac_owner(&e, "PATCH", kCfg,
                  "updateMask=signIn.email,signIn.anonymous,signIn.phoneNumber,signIn.allowDuplicateEmails,"
                  "authorizedDomains,multiTenant.allowTenants,client.permissions,"
                  "emailPrivacyConfig.enableImprovedEmailPrivacy,monitoring.requestLogging.enabled",
                  "{\"signIn\":{\"email\":{\"enabled\":true,\"passwordRequired\":true},"
                  "\"anonymous\":{\"enabled\":true},"
                  "\"phoneNumber\":{\"enabled\":true,\"testPhoneNumbers\":{\"+16505550101\":\"123456\"}},"
                  "\"allowDuplicateEmails\":true},"
                  "\"authorizedDomains\":[\"localhost\",\"example.com\"],"
                  "\"multiTenant\":{\"allowTenants\":true},"
                  "\"client\":{\"permissions\":{\"disabledUserSignup\":true,\"disabledUserDeletion\":true}},"
                  "\"emailPrivacyConfig\":{\"enableImprovedEmailPrivacy\":true},"
                  "\"monitoring\":{\"requestLogging\":{\"enabled\":true}}}") == 200U);
  CHECK(sac_owner(&e, "GET", kCfg, "", "") == 200U);
  CHECK(sac_has(&e, "\"example.com\"") && sac_has(&e, "\"allowTenants\":true") &&
        sac_has(&e, "\"disabledUserSignup\":true") && sac_has(&e, "\"enableImprovedEmailPrivacy\":true"));

  /* Sign-in validation failures: invalid domain, invalid phone, >10 phone numbers. */
  CHECK(sac_owner(&e, "PATCH", kCfg, "updateMask=authorizedDomains", "{\"authorizedDomains\":[\"\"]}") == 400U);
  CHECK(sac_owner(&e, "PATCH", kCfg, "updateMask=signIn.phoneNumber.testPhoneNumbers",
                  "{\"signIn\":{\"phoneNumber\":{\"testPhoneNumbers\":{\"notphone\":\"123\"}}}}") == 400U);
  CHECK(sac_owner(&e, "PATCH", kCfg, "updateMask=signIn.phoneNumber.testPhoneNumbers",
                  "{\"signIn\":{\"phoneNumber\":{\"testPhoneNumbers\":{"
                  "\"+16505550100\":\"1\",\"+16505550101\":\"1\",\"+16505550102\":\"1\","
                  "\"+16505550103\":\"1\",\"+16505550104\":\"1\",\"+16505550105\":\"1\","
                  "\"+16505550106\":\"1\",\"+16505550107\":\"1\",\"+16505550108\":\"1\","
                  "\"+16505550109\":\"1\",\"+16505550110\":\"1\"}}}}") == 400U);

  /* MFA whole replace, mfa.state update, and strict early MFA error. */
  CHECK(sac_owner(&e, "PATCH", kCfg, "updateMask=mfa",
                  "{\"mfa\":{\"state\":\"ENABLED\",\"enabledProviders\":[\"PHONE_SMS\"]}}") == 200U);
  CHECK(sac_owner(&e, "PATCH", kCfg, "updateMask=mfa.state", "{\"mfa\":{\"state\":\"DISABLED\"}}") == 200U);
  CHECK(sac_owner(&e, "PATCH", kCfg, "updateMask=mfa,bad.field", "{\"mfa\":{\"state\":\"BOGUS\"}}") == 400U);
  CHECK(sac_owner(&e, "PATCH", kCfg, "updateMask=mfa.state,bad.field", "{\"mfa\":{\"state\":\"BOGUS\"}}") == 400U);

  /* Blocking functions: invalid keys/types rejected (400); valid shape refused (FAILED_PRECONDITION). */
  CHECK(sac_owner(&e, "PATCH", kCfg, "updateMask=blockingFunctions",
                  "{\"blockingFunctions\":{\"unknown\":{}}}") == 400U);
  CHECK(sac_owner(&e, "PATCH", kCfg, "updateMask=blockingFunctions",
                  "{\"blockingFunctions\":{\"triggers\":{\"badEvent\":{}}}}") == 400U);
  CHECK(sac_owner(&e, "PATCH", kCfg, "updateMask=blockingFunctions",
                  "{\"blockingFunctions\":{\"triggers\":{\"beforeCreate\":\"nope\"}}}") == 400U);
  CHECK(sac_owner(&e, "PATCH", kCfg, "updateMask=blockingFunctions",
                  "{\"blockingFunctions\":{\"triggers\":{\"beforeCreate\":{\"extra\":1}}}}") == 400U);
  CHECK(sac_owner(&e, "PATCH", kCfg, "updateMask=blockingFunctions",
                  "{\"blockingFunctions\":{\"triggers\":{\"beforeCreate\":{\"functionUri\":42}}}}") == 400U);
  CHECK(sac_owner(&e, "PATCH", kCfg, "updateMask=blockingFunctions",
                  "{\"blockingFunctions\":{\"forwardInboundCredentials\":{\"idToken\":\"yes\"}}}") == 400U);
  CHECK(sac_owner(&e, "PATCH", kCfg, "updateMask=blockingFunctions",
                  "{\"blockingFunctions\":{\"triggers\":{\"beforeCreate\":{"
                  "\"functionUri\":\"https://fn.example/bc\"}},"
                  "\"forwardInboundCredentials\":{\"idToken\":true}}}") == 400U &&
        sac_has(&e, "FAILED_PRECONDITION"));

  /* a_strict_update_takes_back_what_a_read_answered */
  CHECK(sac_owner(&e, "PATCH", kCfg, "updateMask=blockingFunctions",
                  "{\"blockingFunctions\":{\"triggers\":{\"beforeCreate\":{"
                  "\"functionUri\":\"https://us-central1-p1.cloudfunctions.net/create\"}}}}") == 200U);
  CHECK(sac_owner(&e, "GET", kCfg, "", "") == 200U && sac_has(&e, "us-central1-p1.cloudfunctions.net/create"));
  femu_json_val_t read_config;
  CHECK(femu_json_parse(e.c.body, &e.arena, &read_config) == FEMU_JSON_OK);
  femu_slice_t saved;
  CHECK(femu_json_write(femu_json_object_get(&read_config, femu_slice_from_cstr("blockingFunctions")), &e.arena, &saved) == FEMU_JSON_OK);
  char patch[1024];
  CHECK(saved.len < 950U);
  snprintf(patch, sizeof(patch), "{\"blockingFunctions\":%.*s}", (int)saved.len, (const char *)saved.ptr);
  CHECK(sac_owner(&e, "PATCH", kCfg, "updateMask=blockingFunctions", patch) == 200U);
  e.c.now = femu_i128_from_sec_nanos(1700004001LL, 0U);
  CHECK(sac_owner(&e, "PATCH", kCfg, "updateMask=blocking_functions.triggers.before_sign_in",
                  "{\"blockingFunctions\":{\"triggers\":{\"beforeSignIn\":{\"functionUri\":\"https://asia-northeast1-p1.cloudfunctions.net/login\","
                  "\"updateTime\":\"2026-09-28T00:00:00Z\"}}}}") == 200U);
  CHECK(sac_has(&e, "net/login") && sac_has(&e, "net/create") && !sac_has(&e, "2026-09-28"));
  CHECK(sac_has(&e, "2023-11-14T23:20:00Z") && sac_has(&e, "2023-11-14T23:20:01Z"));
  CHECK(sac_owner(&e, "PATCH", kCfg, "updateMask=blocking_functions.forward_inbound_credentials.id_token",
                  "{\"blockingFunctions\":{\"forwardInboundCredentials\":{\"idToken\":true}}}") == 200U && sac_has(&e, "\"idToken\":true"));
  e.c.now = femu_i128_from_sec_nanos(1700004002LL, 0U);
  CHECK(sac_owner(&e, "PATCH", kCfg, "updateMask=blocking_functions.triggers.before_create",
                  "{\"blockingFunctions\":{\"triggers\":{\"beforeCreate\":{\"functionUri\":\"https://us-central1-p1.cloudfunctions.net/replaced\"}}}}") == 200U);
  CHECK(sac_has(&e, "net/replaced") && sac_has(&e, "2023-11-14T23:20:02Z") &&
        sac_has(&e, "2023-11-14T23:20:01Z") && !sac_has(&e, "2023-11-14T23:20:00Z"));
  CHECK(sac_owner(&e, "PATCH", kCfg, "updateMask=blocking_functions.triggers.before_create",
                  "{\"blockingFunctions\":{\"triggers\":{\"beforeCreate\":null}}}") == 200U);
  CHECK(sac_owner(&e, "GET", kCfg, "", "") == 200U && !sac_has(&e, "beforeCreate") && sac_has(&e, "net/login"));
  CHECK(sac_owner(&e, "PATCH", kCfg, "updateMask=sms_region_config,smsRegionConfig",
                  "{\"smsRegionConfig\":{\"allowByDefault\":{\"disallowedRegions\":[\"JP\"]}}}") == 200U && sac_has(&e, "\"JP\""));
  CHECK(sac_owner(&e, "PATCH", kCfg, "updateMask=sms_region_config.allow_by_default.disallowed_regions",
                  "{\"smsRegionConfig\":{\"allowByDefault\":{\"disallowedRegions\":[\"CA\"]}}}") == 200U && sac_has(&e, "\"CA\""));
  CHECK(sac_owner(&e, "PATCH", kCfg, "updateMask=sms_region_config",
                  "{\"smsRegionConfig\":{\"allowlistOnly\":{\"allowedRegions\":[\"JP\"]}}}") == 200U && sac_has(&e, "\"JP\""));
  CHECK(sac_owner(&e, "PATCH", kCfg, "updateMask=sms_region_config.allowlist_only.allowed_regions",
                  "{\"smsRegionConfig\":{\"allowlistOnly\":{\"allowedRegions\":[\"GB\"]}}}") == 200U && sac_has(&e, "\"GB\""));

  /* Password policy: enforce with strength options, clear options, and inspect client v2/passwordPolicy. */
  CHECK(sac_owner(&e, "PATCH", kCfg, "updateMask=passwordPolicyConfig",
                  "{\"passwordPolicyConfig\":{\"passwordPolicyEnforcementState\":\"ENFORCE\","
                  "\"forceUpgradeOnSignin\":true,\"passwordPolicyVersions\":[{\"customStrengthOptions\":{"
                  "\"minPasswordLength\":8,\"maxPasswordLength\":20,\"containsLowercaseCharacter\":true,"
                  "\"containsUppercaseCharacter\":true,\"containsNumericCharacter\":true,"
                  "\"containsNonAlphanumericCharacter\":true}}]}}") == 200U);
  CHECK(sac_owner(&e, "GET", "/identitytoolkit.googleapis.com/v2/passwordPolicy", "key=fake", "") == 200U);
  CHECK(sac_has(&e, "\"allowedNonAlphanumericCharacters\"") && sac_has(&e, "\"forceUpgradeOnSignin\":true") &&
        sac_has(&e, "\"minPasswordLength\":8"));
  CHECK(sac_owner(&e, "PATCH", kCfg, "updateMask=passwordPolicyConfig",
                  "{\"passwordPolicyConfig\":null}") == 200U);

  /* Quota: signUpQuotaConfig (with fractional duration) and invalid quotaSimulation rejected. */
  CHECK(sac_owner(&e, "PATCH", kCfg, "updateMask=quota.signUpQuotaConfig",
                  "{\"quota\":{\"signUpQuotaConfig\":{\"quota\":\"10\","
                  "\"startTime\":\"2025-01-01T00:00:00Z\",\"quotaDuration\":\"3600.5s\"}}}") == 200U);
  CHECK(sac_owner(&e, "PATCH", kCfg, "updateMask=quota.quotaSimulation",
                  "{\"quota\":{\"quotaSimulation\":{\"mode\":\"observe\",\"algorithm\":\"fixed-window-v1\","
                  "\"defaultQuotaPerHour\":100,\"maxTrackedBuckets\":64}}}") == 200U);
  CHECK(sac_owner(&e, "PATCH", kCfg, "updateMask=quota.quotaSimulation.mode",
                  "{\"quota\":{\"quotaSimulation\":{\"mode\":\"BOGUS\"}}}") == 400U);

  /* SMS region config valid and invalid oneof. */
  CHECK(sac_owner(&e, "PATCH", kCfg, "updateMask=smsRegionConfig",
                  "{\"smsRegionConfig\":{\"allowlistOnly\":{\"allowedRegions\":[\"US\",\"JP\"]}}}") == 200U);
  CHECK(sac_owner(&e, "PATCH", kCfg, "updateMask=smsRegionConfig",
                  "{\"smsRegionConfig\":{\"allowByDefault\":{},\"allowlistOnly\":{}}}") == 400U);

  /* Implicit mask (no updateMask query param) updates multiple sections at once. */
  CHECK(sac_owner(&e, "PATCH", kCfg, "",
                  "{\"signIn\":{\"anonymous\":{\"enabled\":false}},\"authorizedDomains\":[\"a.example\"]}") == 200U);
  CHECK(sac_has(&e, "\"a.example\""));

  /* Emulator config route: GET, PATCH, wrong project, unsupported method, malformed JSON. */
  static const char kEmuCfg[] = "/emulator/v1/projects/p1/config";
  CHECK(sac_req(&e, "GET", kEmuCfg, "", NULL, "") == 200U);
  CHECK(sac_req(&e, "PATCH", kEmuCfg, "", NULL,
                "{\"signIn\":{\"allowDuplicateEmails\":false},"
                "\"emailPrivacyConfig\":{\"enableImprovedEmailPrivacy\":false}}") == 200U &&
        sac_has(&e, "\"allowDuplicateEmails\":false") &&
        sac_has(&e, "\"enableImprovedEmailPrivacy\":false"));
  CHECK(sac_req(&e, "PATCH", kEmuCfg, "", NULL, "{bad") == 400U);
  CHECK(sac_req(&e, "DELETE", kEmuCfg, "", NULL, "") == 405U);
  CHECK(sac_req(&e, "GET", "/emulator/v1/projects/wrong/config", "", NULL, "") == 400U);

  static const char *const bad_targets[] = {
      "https://us-central1-other.cloudfunctions.net/f", "https://user@us-central1-p1.cloudfunctions.net/f",
      "https://-p1.cloudfunctions.net/f", "https://us-central1-p1.cloudfunctions.net/a/b",
      "https://us-central1-p1.cloudfunctions.net/f?x=1", "fireemu://functions/other/us-central1/f"};
  for (size_t i = 0; i < sizeof(bad_targets) / sizeof(bad_targets[0]); ++i) {
    snprintf(patch, sizeof(patch), "{\"blockingFunctions\":{\"triggers\":{\"beforeCreate\":{\"functionUri\":\"%s\"}}}}", bad_targets[i]);
    CHECK(sac_owner(&e, "PATCH", kCfg, "updateMask=blockingFunctions", patch) == 400U && sac_has(&e, "FAILED_PRECONDITION"));
  }
  CHECK(sac_owner(&e, "GET", kCfg, "", "") == 200U && sac_has(&e, "net/login"));
  CHECK(sac_owner(&e, "PATCH", kCfg, "updateMask=blockingFunctions", "{\"blockingFunctions\":null}") == 200U);
  CHECK(sac_owner(&e, "GET", kCfg, "", "") == 200U && sac_has(&e, "\"blockingFunctions\":{}"));
  sac_close(&e);

  sac_open(&e, SAC_EMULATOR);
  CHECK(sac_owner(&e, "PATCH", kCfg, "updateMask=blockingFunctions",
                  "{\"blockingFunctions\":{\"triggers\":{\"beforeCreate\":{\"functionUri\":\"fireemu://functions/p1/us-central1/f\"}}}}") == 200U);
  CHECK(sac_owner(&e, "GET", kCfg, "", "") == 200U && sac_has(&e, "fireemu://functions/p1/us-central1/f"));
  CHECK(sac_owner(&e, "PATCH", kCfg, "updateMask=blockingFunctions",
                  "{\"blockingFunctions\":{\"triggers\":{\"beforeCreate\":null}}}") == 200U);
  CHECK(sac_owner(&e, "GET", kCfg, "", "") == 200U && !sac_has(&e, "beforeCreate"));
  CHECK(sac_owner(&e, "PATCH", kCfg, "updateMask=blockingFunctions", "{}") == 200U);
  CHECK(sac_owner(&e, "GET", kCfg, "", "") == 200U && sac_has(&e, "\"blockingFunctions\":{}"));
  CHECK(sac_owner(&e, "PATCH", kCfg, "updateMask=blockingFunctions",
                  "{\"blockingFunctions\":{\"forwardInboundCredentials\":{\"idToken\":true}}}") == 200U);
  CHECK(sac_owner(&e, "PATCH", kCfg, "", "{\"blockingFunctions\":null}") == 200U);
  CHECK(sac_owner(&e, "GET", kCfg, "", "") == 200U && sac_has(&e, "\"blockingFunctions\":{}"));
  sac_close(&e);
}

static FEMU_TEST_NOINLINE void test_cov_auth_config_client_seeds_and_artifacts(void) {
  /* Client read routes across emulator and strict profiles. */
  {
    sac_env_t e;
    sac_open(&e, SAC_EMULATOR);
    CHECK(sac_req(&e, "GET", "/identitytoolkit.googleapis.com/v1/projects", "key=fake", NULL, "") == 200U &&
          sac_has(&e, "\"localhost\""));
    CHECK(sac_req(&e, "GET", "/identitytoolkit.googleapis.com/v2/passwordPolicy", "key=fake", NULL, "") == 200U &&
          sac_has(&e, "\"enforcementState\":\"ENFORCE\""));
    CHECK(sac_req(&e, "GET", "/identitytoolkit.googleapis.com/v1/recaptchaParams", "key=fake", NULL, "") == 200U &&
          !sac_has(&e, "producerProjectNumber"));
    /* recaptchaConfig query validation. */
    CHECK(sac_req(&e, "GET", "/identitytoolkit.googleapis.com/v2/recaptchaConfig", "", NULL, "") == 400U &&
          sac_has(&e, "MISSING_CLIENT_TYPE"));
    CHECK(sac_req(&e, "GET", "/identitytoolkit.googleapis.com/v2/recaptchaConfig", "clientType=NOPE", NULL, "") == 400U);
    CHECK(sac_req(&e, "GET", "/identitytoolkit.googleapis.com/v2/recaptchaConfig",
                  "clientType=CLIENT_TYPE_WEB", NULL, "") == 400U &&
          sac_has(&e, "MISSING_RECAPTCHA_VERSION"));
    CHECK(sac_req(&e, "GET", "/identitytoolkit.googleapis.com/v2/recaptchaConfig",
                  "clientType=CLIENT_TYPE_WEB&version=ENTERPRISE", NULL, "") == 200U &&
          sac_has(&e, "ENFORCEMENT_STATE_UNSPECIFIED") && sac_has(&e, "\"useSmsBotScore\":false"));
    /* Configure recaptchaConfig and verify readback. */
    CHECK(sac_owner(&e, "PATCH", "/identitytoolkit.googleapis.com/admin/v2/projects/p1/config",
                    "updateMask=recaptchaConfig",
                    "{\"recaptchaConfig\":{\"emailPasswordEnforcementState\":\"AUDIT\","
                    "\"phoneEnforcementState\":\"ENFORCE\",\"useSmsBotScore\":true,"
                    "\"useSmsTollFraudProtection\":true}}") == 200U);
    CHECK(sac_req(&e, "GET", "/identitytoolkit.googleapis.com/v2/recaptchaConfig",
                  "clientType=CLIENT_TYPE_WEB&version=ENTERPRISE", NULL, "") == 200U &&
          sac_has(&e, "\"AUDIT\"") && sac_has(&e, "\"ENFORCE\"") &&
          sac_has(&e, "\"useSmsBotScore\":true") && sac_has(&e, "\"useSmsTollFraudProtection\":true"));
    sac_close(&e);

    sac_open(&e, SAC_STRICT);
    CHECK(sac_req(&e, "GET", "/identitytoolkit.googleapis.com/v1/recaptchaParams", "key=fake", NULL, "") == 200U &&
          sac_has(&e, "\"producerProjectNumber\":\"000000000000\""));
    CHECK(sac_req(&e, "GET", "/identitytoolkit.googleapis.com/v1/projects", "key=fake", NULL, "") == 200U &&
          sac_has(&e, "\"projectId\":\"p1\""));
    sac_close(&e);
  }

  /* Profile-seeded config doc, password policy refusal helper, copy/restore helpers, and artifact round-trip. */
  {
    femu_arena_t arena;
    CHECK(femu_arena_init(&arena, 8U * 1024U * 1024U));
    femu_cow_btree_t fs_store;
    femu_btree_init(&fs_store);
    femu_services_t svc;
    CHECK(femu_services_init(&svc, &fs_store));
    femu_profile_set(&svc.profile, FEMU_PROFILE_STRICT);
    svc.profile.auth_signin_email_enabled = FEMU_TRISTATE_TRUE;
    svc.profile.auth_signin_password_required = FEMU_TRISTATE_TRUE;
    svc.profile.auth_signin_anonymous_enabled = FEMU_TRISTATE_FALSE;
    svc.profile.auth_signin_phone_enabled = FEMU_TRISTATE_TRUE;
    svc.profile.auth_signin_test_phones_present = true;
    svc.profile.auth_signin_test_phone_count = 1U;
    strcpy(svc.profile.auth_signin_test_phones[0].phone, "+16505550199");
    svc.profile.auth_signin_test_phones[0].code = femu_slice_from_cstr("654321");
    femu_slice_t domains[2] = {femu_slice_from_cstr("localhost"), femu_slice_from_cstr("seeded.example")};
    svc.profile.auth_authorized_domains_present = true;
    svc.profile.auth_authorized_domains = domains;
    svc.profile.auth_authorized_domain_count = 2U;
    svc.profile.auth_password_policy_present = true;
    svc.profile.auth_password_policy_enforce = true;
    svc.profile.auth_password_policy_force_upgrade = true;
    svc.profile.auth_password_policy_min_length = 8U;
    svc.profile.auth_password_policy_has_max_length = true;
    svc.profile.auth_password_policy_max_length = 12U;
    svc.profile.auth_password_policy_require_upper = true;
    svc.profile.auth_password_policy_require_lower = true;
    svc.profile.auth_password_policy_require_numeric = true;
    svc.profile.auth_password_policy_require_non_alnum = true;
    svc.profile.auth_signup_quota_present = true;
    svc.profile.auth_signup_quota_num = 5U;
    svc.profile.auth_signup_quota_start = femu_i128_from_sec_nanos(1700000000LL, 250000000U);
    svc.profile.auth_signup_quota_duration = femu_i128_from_sec_nanos(3600LL, 500000000U);
    svc.profile.auth_quota_sim_explicit = true;
    svc.profile.auth_quota_sim_mode = 1U;
    svc.profile.auth_quota_sim_default_per_hour = 50U;
    svc.profile.auth_quota_sim_max_buckets = 16U;
    svc.profile.auth_client_permissions_explicit = true;
    svc.profile.auth_disable_user_signup = true;

    /* Password policy refusal paths via seeded override. */
    CHECK(strcmp(auth_config_password_policy_refusal(&svc, femu_slice_from_cstr("abc"), false, NULL, &arena),
                 "WEAK_PASSWORD : Password should be at least 6 characters") == 0);
    const char *msg = auth_config_password_policy_refusal(&svc, femu_slice_from_cstr("abcdefg"), true, NULL, &arena);
    CHECK(msg != NULL && strstr(msg, "PASSWORD_DOES_NOT_MEET_REQUIREMENTS") != NULL &&
          strstr(msg, "at least 8 characters") != NULL);
    msg = auth_config_password_policy_refusal(&svc, femu_slice_from_cstr("Ab1!xxxxxxxxxxxx"), false, NULL, &arena);
    CHECK(msg != NULL && strstr(msg, "at most 12 characters") != NULL);
    CHECK(auth_config_password_policy_refusal(&svc, femu_slice_from_cstr("Ab1!good"), true, NULL, &arena) == NULL);

    /* An unrepresentable policy does not block export. */
    femu_auth_artifact_project_t exported;
    memset(&exported, 0, sizeof(exported));
    CHECK(femu_auth_artifact_export_project(&svc, &arena, &exported) == NULL);

    /* A clean project exports an empty sidecar until members/quota are written. */
    svc.profile.auth_password_policy_present = false;
    svc.profile.auth_signup_quota_present = false;
    svc.profile.auth_quota_sim_explicit = false;
    memset(&exported, 0, sizeof(exported));
    CHECK(femu_auth_artifact_export_project(&svc, &arena, &exported) == NULL);

    /* Exercise the remaining settings without a domain seed. */
    svc.profile.auth_authorized_domains_present = false;
    svc.profile.auth_authorized_domain_count = 0U;
    /* Write members + quota into the store and export again. */
    femu_slice_t out_body;
    femu_http_header_t h[1] = {{femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")}};
    size_t xhc = 0U;
    femu_http_header_t xh[8];
    CHECK(m6_dispatch_req(&svc, &arena, femu_i128_from_sec_nanos(1700004000LL, 0U), "PATCH",
                          "/identitytoolkit.googleapis.com/admin/v2/projects/p1/config",
                          "updateMask=recaptchaConfig,quota.quotaSimulation,quota.signUpQuotaConfig", h, 1U,
                          femu_slice_from_cstr("{\"recaptchaConfig\":{\"emailPasswordEnforcementState\":\"AUDIT\"},"
                                               "\"quota\":{\"quotaSimulation\":{\"mode\":\"observe\","
                                               "\"algorithm\":\"fixed-window-v1\",\"defaultQuotaPerHour\":42,"
                                               "\"maxTrackedBuckets\":8},\"signUpQuotaConfig\":{\"quota\":\"7\","
                                               "\"startTime\":\"2025-01-01T00:00:00.250Z\","
                                               "\"quotaDuration\":\"120.5s\"}}}"),
                          xh, &xhc, &out_body) == 200U);
    memset(&exported, 0, sizeof(exported));
    CHECK(femu_auth_artifact_export_project(&svc, &arena, &exported) == NULL);
    CHECK(exported.sidecar.len > 0U);

    femu_auth_artifact_project_t restored;
    memset(&restored, 0, sizeof(restored));
    CHECK(femu_auth_artifact_read_settings(svc.project_id, exported.sidecar, &arena, &restored));
    CHECK(restored.members != NULL && restored.quota_simulation != NULL && restored.sign_up_quota != NULL);
    /* Restoring into a fresh service applies members, quotaSimulation, and temporaryQuota cleanly. */
    {
      femu_cow_btree_t fs2;
      femu_btree_init(&fs2);
      femu_services_t svc2;
      CHECK(femu_services_init(&svc2, &fs2));
      femu_profile_set(&svc2.profile, FEMU_PROFILE_STRICT);
      CHECK(femu_auth_artifact_restore_project(&svc2, &arena, &restored));
      femu_services_destroy(&svc2);
      femu_btree_destroy(&fs2);
    }

    /* Invalid artifact envelopes are rejected. */
    CHECK(!femu_auth_artifact_read_settings(svc.project_id, femu_slice_from_cstr("{}"), &arena, &restored));
    CHECK(!femu_auth_artifact_read_settings(
        svc.project_id,
        femu_slice_from_cstr("{\"version\":1,\"projectId\":\"p1\",\"project\":{},\"namespaces\":[]}"),
        &arena, &restored));
    CHECK(!femu_auth_artifact_read_settings(
        svc.project_id,
        femu_slice_from_cstr("{\"version\":2,\"projectId\":\"other\",\"project\":{},\"namespaces\":[]}"),
        &arena, &restored));
    CHECK(!femu_auth_artifact_read_settings(
        svc.project_id,
        femu_slice_from_cstr("{\"version\":2,\"projectId\":\"p1\",\"project\":{\"configMembers\":[]},\"namespaces\":[]}"),
        &arena, &restored));
    CHECK(!femu_auth_artifact_read_settings(
        svc.project_id,
        femu_slice_from_cstr("{\"version\":2,\"projectId\":\"p1\",\"project\":{\"quota\":{\"mode\":\"NOPE\","
                             "\"algorithm\":\"fixed-window-v1\",\"defaultQuotaPerHour\":1,\"maxTrackedBuckets\":1}},"
                             "\"namespaces\":[]}"),
        &arena, &restored));

    /* Copy and restore authorized domains seed helpers. */
    femu_cow_btree_t staged;
    femu_btree_init(&staged);
    CHECK(femu_auth_copy_project_config(&svc, &svc.auth_store, &staged));
    CHECK(femu_auth_restore_authorized_domains_seed(&svc, &staged));
    femu_btree_destroy(&staged);

    femu_services_destroy(&svc);
    femu_btree_destroy(&fs_store);
    femu_arena_destroy(&arena);
  }

  /* femu_auth_parse_tenant_seeds validation and success paths. */
  {
    femu_arena_t out_arena, scratch;
    CHECK(femu_arena_init(&out_arena, 2U * 1024U * 1024U));
    CHECK(femu_arena_init(&scratch, 2U * 1024U * 1024U));
    femu_profile_t prof;
    memset(&prof, 0, sizeof(prof));
    femu_profile_set(&prof, FEMU_PROFILE_STRICT);
    prof.auth_allow_tenants_configured = FEMU_TRISTATE_TRUE;
    const femu_auth_tenant_seed_t *seeds = NULL;
    size_t count = 0U;
    char err[512];
    femu_json_val_t v;

    CHECK(femu_auth_parse_tenant_seeds(NULL, &prof, &out_arena, &scratch, &seeds, &count, err, sizeof(err)));
    CHECK(count == 0U);
    CHECK(cov_ap_parse_json(&scratch, "{}", &v));
    CHECK(!femu_auth_parse_tenant_seeds(&v, &prof, &out_arena, &scratch, &seeds, &count, err, sizeof(err)));
    CHECK(strstr(err, "must be an array") != NULL);
    CHECK(cov_ap_parse_json(&scratch, "[42]", &v));
    CHECK(!femu_auth_parse_tenant_seeds(&v, &prof, &out_arena, &scratch, &seeds, &count, err, sizeof(err)));
    CHECK(cov_ap_parse_json(&scratch, "[{\"tenantId\":\"bad_id\",\"displayName\":\"Acme\"}]", &v));
    CHECK(!femu_auth_parse_tenant_seeds(&v, &prof, &out_arena, &scratch, &seeds, &count, err, sizeof(err)));
    CHECK(cov_ap_parse_json(&scratch, "[{\"tenantId\":\"t-a\",\"displayName\":\"Acme\",\"unknownField\":true}]", &v));
    CHECK(!femu_auth_parse_tenant_seeds(&v, &prof, &out_arena, &scratch, &seeds, &count, err, sizeof(err)));
    CHECK(cov_ap_parse_json(&scratch, "[{\"tenantId\":\"t-a\",\"displayName\":\"Acme\"},{\"tenantId\":\"T-A\",\"displayName\":\"Beta\"}]", &v));
    CHECK(!femu_auth_parse_tenant_seeds(&v, &prof, &out_arena, &scratch, &seeds, &count, err, sizeof(err)));
    CHECK(strstr(err, "repeats an earlier entry") != NULL);

    /* Generated tenantId format check. */
    prof.auth_tenant_id_format_generated = true;
    CHECK(cov_ap_parse_json(&scratch, "[{\"tenantId\":\"not-generated\",\"displayName\":\"Acme\"}]", &v));
    CHECK(!femu_auth_parse_tenant_seeds(&v, &prof, &out_arena, &scratch, &seeds, &count, err, sizeof(err)));
    CHECK(cov_ap_parse_json(&scratch, "[{\"tenantId\":\"acme-ab12c\",\"displayName\":\"acme\"}]", &v));
    CHECK(femu_auth_parse_tenant_seeds(&v, &prof, &out_arena, &scratch, &seeds, &count, err, sizeof(err)));
    CHECK(count == 1U && cov_ap_eq(seeds[0].id, "acme-ab12c"));

    /* productionExact requires allowTenants: true. */
    femu_profile_set_production_exact(&prof, true);
    prof.auth_tenant_id_format_generated = false;
    prof.auth_allow_tenants_configured = FEMU_TRISTATE_FALSE;
    CHECK(cov_ap_parse_json(&scratch, "[{\"tenantId\":\"t-ok\",\"displayName\":\"Acme\"}]", &v));
    err[0] = '\0';
    CHECK(!femu_auth_parse_tenant_seeds(&v, &prof, &out_arena, &scratch, &seeds, &count, err, sizeof(err)));
    CHECK(strstr(err, "allowTenants") != NULL);
    prof.auth_allow_tenants_configured = FEMU_TRISTATE_TRUE;
    CHECK(femu_auth_parse_tenant_seeds(&v, &prof, &out_arena, &scratch, &seeds, &count, err, sizeof(err)));
    CHECK(count == 1U);

    femu_arena_destroy(&scratch);
    femu_arena_destroy(&out_arena);
  }
}
