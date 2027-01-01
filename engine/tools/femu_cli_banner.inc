/* Startup diagnostics use the same version as the CLI. */
#include "femu_cli_display.h"
#include "femu_hosting.h"
#include "femu_functions_discovery.h"
#include "femu_auth_view.h"
#include "femu_eventarc_channels.h"
#include "femu_functions_runtime.h"

static void banner_origin(const up_owned_t *o, const char *config, const char *firebase) {
  fputs("  config:           ", stdout);
  if (!config && !o->has_firebase_json) {
    fputs(o->no_config_discovery ? "none (--no-config-discovery)" :
          "none found (no fireemu.toml or fireemu.json in the working directory, no firebase.json in it or the parents the search may enter)", stdout);
    puts("; built-in defaults apply, so no Security Rules are loaded");
    return;
  }
  const char *found = "found in the working directory";
  if (config) {
    char *label = femu_config_display_path(config);
    printf("%s (%s)", label ? label : "", o->config_discovered ? found : "--config");
    free(label);
  }
  if (o->has_firebase_json) {
    const char *origins[] = {"--firebase-json", "its firebaseJson entry",
                             "found in a parent of the working directory, as firebase-tools finds it", found};
    const char *how = origins[banner_firebase_origin(firebase != NULL, config != NULL, o->firebase_json_path[0] == '/')];
    char *label = femu_config_display_path(o->firebase_json_path);
    printf("%s%s (%s)", config ? "; " : "", label ? label : "", how);
    free(label);
  }
  putchar('\n');
}

static void banner_address(char addr[80], const char *host, uint16_t port) {
  char buf[64];
  snprintf(addr, 80, "%s:%u", femu_server_connect_host(host, buf), (unsigned)port);
}

static void banner_storage(const up_owned_t *o, const femu_server_t *s) {
  const femu_firebase_json_t *fb = o->firebase_json;
  uint32_t source = banner_storage_source(fb->storage_count && fb->storage[0].target[0], o->storage_rules != NULL,
                                          s->services.profile.kind == FEMU_PROFILE_STRICT, !strncmp(s->project_id, "demo-", 5));
  if (source == BANNER_STORAGE_TARGETS) {
    fputs("  storage rules:    enforced (", stdout);
    const char *previous = NULL;
    for (size_t i = 0; i < fb->storage_count; i++) {
      size_t next = fb->storage_count;
      for (size_t j = 0; j < fb->storage_count; j++) {
        const char *target = fb->storage[j].target;
        int after = previous ? strcmp(target, previous) : 1;
        int before = after > 0 && next != fb->storage_count ? strcmp(target, fb->storage[next].target) : 0;
        next = banner_storage_next(fb->storage_count, next, j, after, before);
      }
      if (next == fb->storage_count) break;
      previous = fb->storage[next].target;
      printf("%s%s -> %s", i ? ", " : "", previous, fb->storage[next].rules);
    }
    puts(")");
  } else if (source == BANNER_STORAGE_FILE) {
    printf("  storage rules:    enforced from %s\n", fb->storage_count ? fb->storage[0].rules : o->config.storage_rules);
  } else if (source == BANNER_STORAGE_STRICT) {
    puts("  storage rules:    none loaded, so every end-user request is refused with production's 400 \"bucket has not been set up\" answer; set storage.rules in firebase.json or fireemu.toml (the owner credential and the JSON API are unaffected)");
  } else if (source == BANNER_STORAGE_DEMO) {
    puts("  storage rules:    none loaded, so the official emulator's open rules apply to this demo project and every request is allowed; set storage.rules in firebase.json to enforce rules");
  } else {
    puts("  storage rules:    none loaded, so every end-user request is denied with 403; set storage.rules in firebase.json or fireemu.toml (the owner credential and the JSON API are unaffected)");
  }
}

static void banner_dead_letters(const up_owned_t *o, const femu_server_t *s) {
  const femu_profile_t *p = &s->services.profile;
  uint32_t policy = banner_letters_policy(p->kind == FEMU_PROFILE_STRICT, p->pubsub_dead_letter_iam);
  if (policy == BANNER_LETTERS_HIDDEN) return;
  if (policy == BANNER_LETTERS_IMPLICIT) {
    puts("  dead letters:     forwarded without grants (pubsub.deadLetterAuthorization \"implicit\"); productionExact requires them");
    return;
  }
  femu_slice_t id = femu_slice_from_cstr(s->project_id);
  uint64_t number = femu_ea_project_number(s->project_id);
  for (size_t i = 0; i < p->auth_project_number_count; i++)
    if (femu_slice_eq(p->auth_project_numbers[i].project, id)) number = p->auth_project_numbers[i].number;
  femu_slice_t explicit_number = {0};
  for (size_t i = 0; i < o->config.pubsub_project_number_count; i++)
    if (femu_slice_eq(o->config.pubsub_project_numbers[i].project, id)) explicit_number = o->config.pubsub_project_numbers[i].number;
  fputs("  dead letters:     forwarded after roles/pubsub.subscriber on the source subscription and roles/pubsub.publisher on the dead-letter topic are granted to serviceAccount:service-", stdout);
  if (explicit_number.len) fwrite(explicit_number.ptr, 1, explicit_number.len, stdout);
  else printf("%" PRIu64, number);
  puts("@gcp-sa-pubsub.iam.gserviceaccount.com");
}

static void banner_database(const up_owned_t *o, const femu_profile_t *p, const char *addr) {
  fputs("  database rules:   ", stdout);
  for (size_t i = 0; i < o->rtdb.count; i++)
    printf("%s%s <- %s", i ? ", " : "", o->rtdb.items[i].instance, o->rtdb.items[i].path);
  static const char *const access[] = {
    "every request is allowed (database.defaultAccess = open",
    "only the owner credential reads and writes (database.defaultAccess = locked"
  };
  uint32_t policy = banner_rules_policy(o->rtdb.count != 0, p->database_default_access_locked);
  printf("%s%s, %s)\n", policy == BANNER_RULES_FILE ? "; another instance: " : "none in firebase.json, so ",
         access[(unsigned)p->database_default_access_locked],
         femu_profile_development_default_source(p, FEMU_DEVDEF_DATABASE_DEFAULT_ACCESS));
  for (size_t i = 0; i < o->rtdb.count; ++i)
    printf("  database REST:    http://%s/.json?ns=%s\n", addr, o->rtdb.items[i].instance);
}

static void banner_rules(const up_owned_t *o, const femu_server_config_t *cfg, uint16_t assertion_port) {
  if (assertion_port) printf("  firestore assertions (read-only): 127.0.0.1:%u\n", (unsigned)assertion_port);
  if (cfg->rules_disabled) {
    puts("  firestore rules:  disabled by config (every request is allowed)");
    return;
  }
  const femu_firebase_json_database_t *def = femu_firebase_json_database(o->firebase_json, "(default)");
  uint32_t policy = banner_rules_policy(o->firestore_rules != NULL, cfg->profile->refuse_without_ruleset);
  if (policy == BANNER_RULES_FILE)
    printf("  firestore rules:  enforced from %s\n", def && *def->rules ? def->rules : o->config.rules_source);
  else if (policy == BANNER_RULES_DENY)
    puts("  firestore rules:  none loaded, so every client request is refused with PERMISSION_DENIED, as production refuses it without a release; set firestore.rules in firebase.json, rules.source in fireemu.toml, or PUT /v1/rules (the owner credential and the Admin SDK are unaffected)");
  else
    puts("  firestore rules:  none loaded, so every request is allowed, as the official emulator allows it; set firestore.rules in firebase.json, rules.source in fireemu.toml, or PUT /v1/rules to enforce rules");
  for (size_t i = 0; i < o->firebase_json->database_count; i++) {
    const femu_firebase_json_database_t *db = &o->firebase_json->databases[i];
    if (*db->rules && strcmp(db->database, "(default)"))
      printf("  firestore rules [%s]: enforced from %s\n", db->database, db->rules);
  }
}

static void banner_appcheck(const femu_server_t *s, const femu_server_config_t *cfg, unsigned targets, const char *http) {
  const femu_appcheck_t *ac = s->services.appcheck;
  if (!femu_appcheck_is_served(ac)) return;
  femu_appcheck_summary_t summary = femu_appcheck_summary(ac);
  fputs("  app check:        exchanges ", stdout);
  if (s->services.profile.appcheck_debug_tokens == FEMU_APPCHECK_DEBUG_TOKENS_ANY)
    fputs("any well-formed debug token (appCheck.debugTokens \"any\")", stdout);
  else printf("%zu registered app(s)", summary.app_count);
  printf("   FIREEMU_APP_CHECK_EMULATOR_HOST=%s   JWKS: http://%s/v1/jwks (kid %s)\n", http, http,
         summary.kid ? summary.kid : "being generated in the background");
  if (banner_appcheck_note(femu_appcheck_is_served(ac), targets & FEMU_APPCHECK_TARGET_APPCHECK, targets & FEMU_APPCHECK_TARGET_FUNCTIONS))
    puts("  note: the verifier is included although --only names neither appcheck nor functions, because appCheck.services configures a selected product; add appcheck to --only to silence this");
  printf("  app check modes:  auth=%s firestore=%s storage=%s database=%s (REST/SSE only)   (Firestore covers unary gRPC, REST, Write/Listen streams and WebChannel; Storage covers resumable uploads too)\n",
         cli_mode_names[banner_mode(femu_appcheck_selected_mode(ac, FEMU_APPCHECK_SVC_AUTH))],
         cli_mode_names[banner_mode(femu_appcheck_selected_mode(ac, FEMU_APPCHECK_SVC_FIRESTORE))],
         cli_mode_names[banner_mode(femu_appcheck_selected_mode(ac, FEMU_APPCHECK_SVC_STORAGE))],
         cli_database_modes[banner_mode(femu_appcheck_selected_mode(ac, FEMU_APPCHECK_SVC_DATABASE))]);
  if (s->fn_rt && cfg->functions_dir && !femu_functions_python(cfg->functions_dir, cfg->functions_runtime))
    puts("  app check callables: the trusted callable protocol is active; enforceAppCheck is honoured per function");
}


static const char *const banner_bool[2] = {"false", "true"};

static void banner_debug(const femu_server_config_t *cfg, const femu_server_t *s, const femu_product_selection_t *only) {
  const femu_profile_t *p = cfg->profile;
  const femu_appcheck_t *ac = s->services.appcheck;
  printf("  resolved config:  RuntimeConfig { profile: %s, production_exact: %s, edition: %s, api_mode: Native, index_policy: %s, enforce_limits: %s, token_acceptance: %s, require_demo_prefix: %s, clock_start_pinned: %s, seed: \"[redacted]\", auth_project: \"[redacted]\", id_token_signing: %s, rules_enforced: %s, app_check_enabled: %s, app_check_apps: %zu, functions_codebases: %zu }\n",
         p->kind == FEMU_PROFILE_STRICT ? "Strict" : "Emulator", banner_bool[p->production_exact],
         p->firestore_enterprise ? "Enterprise" : "Standard",
         p->missing_indexes == FEMU_MISSING_INDEXES_REFUSE ? "Production" : "Emulator", banner_bool[p->enforce_limits],
         p->token_acceptance == FEMU_TOKEN_ACCEPTANCE_VERIFIED ? "Verified" : "EmulatorMock",
         banner_bool[!cfg->sessions_allow_non_demo_projects], banner_bool[s->clock_start_pinned],
         p->id_token_signing_session_rsa ? "SessionRsa" : "UnsignedEmulator", banner_bool[!cfg->rules_disabled],
         banner_bool[banner_explicit_verifier(femu_appcheck_is_served(ac), femu_appcheck_is_implicit(ac))],
         femu_appcheck_summary(ac).app_count, cfg->codebase_count);
  printf("  selection:        Selection { firestore: %s, auth: %s, storage: %s, functions: %s, hosting: %s, eventarc: %s, tasks: %s, pubsub: %s, database: %s, appcheck: %s, explicit: %s, functions_codebase: ",
         banner_bool[!cfg->firestore_disabled], banner_bool[!cfg->auth_disabled], banner_bool[!cfg->storage_disabled],
         banner_bool[(only->appcheck_targets & FEMU_APPCHECK_TARGET_FUNCTIONS) != 0], banner_bool[!only->given || only->hosting],
         banner_bool[only->named[FEMU_PRODUCT_EVENTARC]], banner_bool[only->named[FEMU_PRODUCT_TASKS]],
         banner_bool[!only->given || only->named[FEMU_PRODUCT_PUBSUB]], banner_bool[!only->given || only->named[FEMU_PRODUCT_DATABASE]],
         banner_bool[(only->appcheck_targets & FEMU_APPCHECK_TARGET_APPCHECK) != 0], banner_bool[only->given]);
  if (only->functions_codebase.len)
    printf("Some(\"%.*s\") }\n", (int)only->functions_codebase.len, only->functions_codebase.ptr);
  else puts("None }");
}

static void up_banner(femu_server_t *s, const femu_server_config_t *cfg, const up_owned_t *o,
                      const femu_product_selection_t *only, const char *config, const char *firebase,
                      uint16_t hub_port, const char *indexes, const char *verb, bool debug) {
  const femu_profile_t *p = cfg->profile;
  const femu_bind_hosts_t *hosts = &s->bind_hosts;
  char addr[80], http[80];
  banner_address(http, hosts->auth, s->bound_http_port);
  unsigned targets = only->appcheck_targets;
  bool session_rsa = banner_session_signing(p->id_token_signing_session_rsa, targets & FEMU_APPCHECK_TARGET_AUTH,
                                             targets & FEMU_APPCHECK_TARGET_STORAGE, targets & FEMU_APPCHECK_TARGET_FIRESTORE,
                                             targets & FEMU_APPCHECK_TARGET_FUNCTIONS);
  if (s->blocking_kid[0] || session_rsa ||
      banner_explicit_verifier(femu_appcheck_is_served(s->services.appcheck), femu_appcheck_is_implicit(s->services.appcheck)))
    puts("  generating the RSA signing keys ...");
  if (session_rsa && femu_auth_view_session_key_ensure(&s->services)) {
    /* This preamble uses the requested HTTP address, even when port zero was requested. */
    banner_address(addr, hosts->auth, cfg->http_port);
    printf("  id tokens:        RS256 (kid %s)   JWKS: http://%s/.well-known/jwks.json\n", s->services.auth_session_kid, addr);
    puts("  note: the Firebase Admin SDK verifies only unsigned tokens while FIREBASE_AUTH_EMULATOR_HOST is set; keep auth.idTokenSigning = \"unsigned-emulator\" when the Admin SDK calls verifyIdToken");
  }
  if (s->blocking_kid[0])
    printf("  blocking tokens:  production (RS256 kid %s), key held in memory only\n", s->blocking_kid);
  printf("fireemu %s (v" FEMU_VERSION ")\n", verb);
  banner_origin(o, config, firebase);
  if (only->given && !only->hosting) puts("  hosting:          not selected by --only (nothing is bound)");
  else if (!s->hosting) puts("  hosting:          not configured (hosting.public in firebase.json)");
  else for (size_t i = 0; i < s->hosting->count; i++) {
    const struct femu_site *site = &s->hosting->sites[i];
    const femu_json_val_t *id = femu_json_object_get(site->config, femu_slice_from_cstr("site"));
    banner_address(addr, hosts->hosting, site->port);
    fputs("  hosting", stdout);
    if (id && id->kind == FEMU_JSON_STRING) {
      fputc('[', stdout);
      femu_diagnostic_bytes(stdout, (const char *)id->u.str_val.ptr, id->u.str_val.len);
      fputc(']', stdout);
    }
    printf(" (HTTP):     http://%s/\n", addr);
  }
  if (s->bound_firestore_port) {
    banner_address(addr, hosts->firestore, s->bound_firestore_port);
    printf("  firestore (gRPC + REST): %s   FIRESTORE_EMULATOR_HOST=%s\n", addr, addr);
  } else puts("  firestore:        not selected by --only (nothing is bound)");
  if (!cfg->auth_disabled) {
    printf("  auth (REST):      %s   FIREBASE_AUTH_EMULATOR_HOST=%s\n", http, http);
    if (!p->auth_allow_unsigned_custom_tokens && !p->auth_custom_token_signer_count)
      puts("  custom tokens:    refused (set auth.customTokenSigners to the service accounts' public JWK sets, or set auth.allowUnsignedCustomTokens to true for the Admin SDK's unsigned emulator tokens)");
    uint32_t notice = banner_idp_notice(p->kind == FEMU_PROFILE_STRICT, p->auth_idp_assertions_signed, p->auth_idp_issuer_count);
    if (notice == BANNER_IDP_FIXTURE) puts("  identity providers: fixture IdP (assertions and the sign-in widget are accepted unverified, as by the official emulator; set auth.idpAssertions \"signed\" or productionExact for production's verification)");
    else if (notice == BANNER_IDP_NO_ISSUER) puts("  identity providers: OIDC refused (signed assertions accept only signed OIDC ID tokens: set auth.idpSigners to the issuers' public JWK sets); SAML responses are verified with each provider's certificates; the fixture IdP and the built-in providers are refused");
  } else puts("  auth:             not selected by --only (nothing is bound)");
  if (s->bound_storage_port) {
    banner_address(addr, hosts->storage, s->bound_storage_port);
    printf("  storage (HTTP):   %s   FIREBASE_STORAGE_EMULATOR_HOST=%s   STORAGE_EMULATOR_HOST=http://%s\n", addr, addr, addr);
    banner_storage(o, s);
  } else puts("  storage:          not selected by --only (nothing is bound)");
  const femu_fn_registry_t *manifest = s->fn_rt ? femu_fn_runtime_registry(s->fn_rt) : NULL;
  if (s->bound_functions_port) {
    banner_address(addr, hosts->functions, s->bound_functions_port);
    printf("  functions (HTTP): %s   (source: %s)\n", addr, cfg->functions_dir ? cfg->functions_dir : "");
    for (size_t i = 0; manifest && i < manifest->count; i++) {
      const femu_fn_def_t *def = &manifest->defs[i];
      if (def->kind == FEMU_FN_TRIG_HTTPS || def->kind == FEMU_FN_TRIG_CALLABLE)
        printf("  function URL: http://%s/%s/%s/%s\n", addr, s->project_id, def->region, def->name);
    }
  } else if (!(only->appcheck_targets & FEMU_APPCHECK_TARGET_FUNCTIONS)) puts("  functions:        not selected by --only (nothing is bound)");
  else puts("  functions:        not configured (functions.source or --functions <dir>)");
  const uint16_t *ports = s->bound_product_port;
  if (ports[FEMU_PRODUCT_EVENTARC]) {
    banner_address(addr, hosts->eventarc, ports[FEMU_PRODUCT_EVENTARC]);
    printf("  eventarc (HTTP):  %s   CLOUD_EVENTARC_EMULATOR_HOST=http://%s\n", addr, addr);
  } else puts("  eventarc:         not started (requires a Functions codebase)");
  if (ports[FEMU_PRODUCT_TASKS]) {
    banner_address(addr, hosts->tasks, ports[FEMU_PRODUCT_TASKS]);
    printf("  tasks (HTTP):     %s   CLOUD_TASKS_EMULATOR_HOST=%s\n", addr, addr);
  } else puts("  tasks:            not started (requires a Functions codebase)");
  if (ports[FEMU_PRODUCT_PUBSUB]) {
    banner_address(addr, hosts->pubsub, ports[FEMU_PRODUCT_PUBSUB]);
    printf("  pubsub (gRPC):    %s   PUBSUB_EMULATOR_HOST=%s\n", addr, addr);
    banner_dead_letters(o, s);
  } else puts("  pubsub:           not started (configure emulators.pubsub / --pubsub-port, or --only pubsub)");
  if (ports[FEMU_PRODUCT_DATABASE]) {
    banner_address(addr, hosts->database, ports[FEMU_PRODUCT_DATABASE]);
    printf("  database:         %s   FIREBASE_DATABASE_EMULATOR_HOST=%s\n", addr, addr);
    banner_database(o, p, addr);
  } else puts("  database:         not started (configure emulators.database / --database-port, or --only database)");
  uint32_t hub = banner_bind_status(ports[FEMU_HUB_SLOT] != 0, cfg->product_ports[FEMU_HUB_SLOT].enabled);
  if (hub == BANNER_BOUND) {
    banner_address(addr, hosts->hub, ports[FEMU_HUB_SLOT]);
    printf("  emulator hub:     %s   FIREBASE_EMULATOR_HUB=%s   (GET /emulators discovers the suite)\n", addr, addr);
  } else if (hub == BANNER_DISABLED) puts("  emulator hub:     disabled (emulators.hub / daemon.hubPort / --hub-port set to 0)");
  else {
    banner_address(addr, hosts->hub, hub_port);
    printf("  emulator hub:     disabled (cannot bind %s; choose one with --hub-port <n>)\n", addr);
  }
  uint32_t logging = banner_bind_status(*s->logging_addr != 0, cfg->logging_enabled);
  if (logging == BANNER_BOUND)
    printf("  logging (WS):     %s   FIREBASE_LOGGING_EMULATOR_HOST=%s   (EmulatorLog stream)\n", s->logging_addr, s->logging_addr);
  else if (logging == BANNER_DISABLED)
    puts("  logging:          disabled (emulators.logging / daemon.loggingPort / --logging-port set to 0)");
  else
    printf("  logging:          disabled (cannot bind 127.0.0.1:%u; choose one with --logging-port <n>)\n", (unsigned)cfg->logging_port);
  printf("  control API:      http://%s/v1/  (health: /health/live)\n", http);
  puts(femu_profile_banner_line(p->kind));
  printf("  productionExact: %s", p->production_exact ? "true" : "false");
  if (debug) {
    putchar('\n');
    for (femu_devdef_key_t key = 0; key < FEMU_DEVDEF_COUNT; key++) {
      char value[16];
      printf("    %s: %s (%s)\n", femu_devdef_names[key], femu_profile_development_default_value(p, key, value),
             femu_profile_development_default_source(p, key));
    }
  } else printf(" (%d development defaults; use --plan to list)\n", FEMU_DEVDEF_COUNT);
  if (indexes) printf("  missing indexes:  recording to %s on exit (--write-missing-indexes)\n", indexes);
  char clock[FEMU_RFC3339_MAX_BYTES] = {0};
  (void)femu_format_rfc3339(s->baseline_clock.instant, false, clock, NULL);
  printf("  edition: %s   clock: %s (%s)\n", p->firestore_enterprise ? "enterprise" : "standard", clock,
         s->clock_start_pinned ? "pinned by daemon.clockStart" : "wall clock at start; pin with daemon.clockStart");
  puts(cfg->pinned_clock ? "  clock mode: frozen; to follow real time: POST /v1/sessions/default/clock:resume (add {\"syncToRealTime\": true} to jump to the current time) or the Runtime page of the Emulator UI" :
       "  clock mode: following real time; to freeze it: POST /v1/sessions/default/clock:freeze or the Runtime page of the Emulator UI");
  banner_appcheck(s, cfg, only->appcheck_targets, http);
  uint16_t ui = femu_ui_bound_port(s);
  if (ui) {
    banner_address(addr, hosts->ui, ui);
    printf("  ui:               http://%s/ui\n", addr);
  }
  if (s->bound_firestore_port) banner_rules(o, cfg, s->assert_bound_firestore_port);
  if (!cfg->auth_disabled) {
    puts(p->auth_log_action_codes ? "  auth codes:       email action links and SMS codes are printed here as they are issued (they are credentials: do not forward this output to CI or shared logs; auth.logActionCodes = false silences them)" :
         "  auth codes:       not printed (auth.logActionCodes = false); read /emulator/v1/projects/{project}/oobCodes and verificationCodes");
    if (ui) printf("                    in a browser, the Emulator UI lists them with their links: http://%s/ui/auth\n", addr);
    if (banner_totp_note(s->clock_start_pinned, cfg->pinned_clock, p->auth_totp_configured,
                         femu_profile_effective_mfa_state(p) >= FEMU_MFA_STATE_ENABLED,
                         p->auth_mfa_seed_from_file, p->auth_mfa_has_totp, p->auth_mfa_totp_state != 0))
      puts(cfg->pinned_clock ? "  totp clock:       TOTP codes are checked at the emulator clock, which stands still, so codes from an authenticator app do not match; to use one, let the clock follow real time from the current time: POST /v1/sessions/default/clock:resume with {\"syncToRealTime\": true} (Sync to real time on the Runtime page of the Emulator UI), or leave daemon.clockStart and daemon.clock unset (or set daemon.clock = \"realtime\")" : "  totp clock:       TOTP codes are checked at the emulator clock, which runs from the pinned daemon.clockStart, not from the current time, so codes from an authenticator app do not match; to use one, leave daemon.clockStart unset, or move the clock to the current time once (Runtime page of the Emulator UI, or POST /v1/sessions/default/clock:set); it then keeps following real time");
  }
  if (manifest) {
    static const char *const labels[] = {"  functions loaded: ", "  functions loaded: (none)"};
    fputs(labels[manifest->count == 0], stdout);
    for (size_t i = 0; i < manifest->count; i++) printf("%s%s", i ? ", " : "", manifest->defs[i].name);
    putchar('\n');
    for (size_t i = 0; i < manifest->count; i++) {
      const femu_fn_def_t *d = &manifest->defs[i];
      if (d->kind == FEMU_FN_TRIG_DATABASE && d->generation == 2U && strcmp(d->region, "us-central1") != 0) {
        femu_diagnostic_line(
            "warning: function %s targets Realtime Database in region %s (only us-central1 is served locally); trigger will not fire",
            d->name, d->region);
      }
    }
  }
  if (debug) banner_debug(cfg, s, only);
}
