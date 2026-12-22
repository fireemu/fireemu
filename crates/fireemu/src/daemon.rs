//! Runtime assembly and lifecycle for `up` and `exec`.

#![allow(clippy::too_many_lines)]

use std::path::PathBuf;

use crate::term::{errln, outln};
use std::process::ExitCode;
use std::sync::{Arc, Mutex, RwLock};

use fireemu_adapter_grpc::gateway::Gateway;
use fireemu_adapter_grpc::local::LocalBackend;
use fireemu_adapter_grpc::rest::RestState;
use fireemu_adapter_grpc::rules::{NoticeEvent, NoticeLimit, RulesEnforcer, TokenSemantics};
use fireemu_adapter_grpc::serve::serve_multiplexed;
use fireemu_adapter_grpc::service::GatewayService;
use fireemu_adapter_http::identity_toolkit::AuthState;
use fireemu_core_auth::jwt::IdTokenSigner;
use fireemu_core_auth::jwt::RulesTokenPolicy;
use fireemu_core_auth::store::AuthStore;
use fireemu_core_firestore::index::PlanningContext;
use fireemu_core_rules::runtime::{LoadedRules, RulesCompilationCache, RulesetSlot};
use fireemu_core_session::clock::VirtualClock;
use fireemu_core_types::determinism::SplitMix64;
use fireemu_proto_firestore::google::firestore::v1::firestore_server::FirestoreServer;

mod auth_startup;

use super::{
    app_check_state, bind_listeners, child_environment, clock_millis, control, control_state,
    exit_code, functions, hub, hub_emulators, import_export, install_auth_credential_entropy,
    load_rules, load_storage_rules, logical_system_time, plan, print_banner, print_rules_status,
    random_secret, release_storage_spill, reportable_exit_code, runtime_thread_counts,
    service_admission, session_rsa_cache, spawn_child, start_firestore_config_reload_supervisors,
    stop_child, storage_state, ui, wait_child, BoundAddrs, ExecPlan, Exporter, Listeners, Options,
    RedactedRuntimeConfig, RuntimeConfig, Selection, ShutdownSignals, StopRequests, StopSignal,
    Verbosity,
};

struct BoundStartup {
    cfg: RuntimeConfig,
    config_origin: String,
    only: Selection,
    verbosity: Verbosity,
    import: Option<PathBuf>,
    export_on_exit: Option<PathBuf>,
    write_missing_indexes: Option<super::MissingIndexesOutput>,
    quiet: bool,
    clock: Arc<Mutex<VirtualClock>>,
    gateway: Gateway,
    backend: Arc<LocalBackend>,
    text_indexes: Arc<Mutex<fireemu_core_firestore::text_index::TextIndexCatalog>>,
    faults: fireemu_core_session::fault::SharedFaultRegistry,
    tenancy: fireemu_core_session::tenancy::SharedTenancy,
    auth_store: Arc<Mutex<AuthStore>>,
    registry: Arc<fireemu_core_auth::store::AuthRegistry>,
    rules: Arc<RulesetSlot>,
    database_rules: std::collections::BTreeMap<String, Arc<RulesetSlot>>,
    storage_rules: super::LoadedStorageRules,
    barrier: Arc<fireemu_core_session::barrier::AdmissionBarrier>,
    listeners: Listeners,
    ui_listener: Option<tokio::net::TcpListener>,
    ui_note: Option<String>,
    addrs: BoundAddrs,
    control_token: String,
    storage_admin_capability: String,
    app_check: Option<Arc<fireemu_adapter_http::app_check::AppCheckState>>,
    app_check_gate: Option<fireemu_core_app_check::AppCheckGate>,
    callable_trusted_protocol: bool,
    functions_runtime: Option<Arc<fireemu_adapter_functions::runtime::FunctionsRuntime>>,
    blocking_signer: Option<Arc<fireemu_adapter_http::signing::RsaSigner>>,
}

struct ServiceAssembly {
    listen_expiry: fireemu_adapter_grpc::rules::ListenExpiry,
    denial_log: Option<fireemu_core_rules::denial::DenialLog>,
    denial_flush: Option<DenialFlush>,
    cfg: RuntimeConfig,
    config_origin: String,
    only: Selection,
    verbosity: Verbosity,
    import: Option<PathBuf>,
    export_on_exit: Option<PathBuf>,
    write_missing_indexes: Option<super::MissingIndexesOutput>,
    quiet: bool,
    clock: Arc<Mutex<VirtualClock>>,
    gateway: Gateway,
    backend: Arc<LocalBackend>,
    auth_store: Arc<Mutex<AuthStore>>,
    registry: Arc<fireemu_core_auth::store::AuthRegistry>,
    rules: Arc<RulesetSlot>,
    database_rules: std::collections::BTreeMap<String, Arc<RulesetSlot>>,
    listeners: Listeners,
    ui_listener: Option<tokio::net::TcpListener>,
    ui_note: Option<String>,
    addrs: BoundAddrs,
    control_token: String,
    storage_admin_capability: String,
    app_check: Option<Arc<fireemu_adapter_http::app_check::AppCheckState>>,
    callable_trusted_protocol: bool,
    functions_runtime: Option<Arc<fireemu_adapter_functions::runtime::FunctionsRuntime>>,
    log_bus: fireemu_adapter_logging::LogBus,
    firestore_policy: Option<Arc<fireemu_core_app_check::ServiceAdmission>>,
    auth: Arc<AuthState>,
    auth_operation_gate: Arc<Mutex<()>>,
    storage: Arc<fireemu_adapter_http::storage::StorageState>,
    control: Arc<fireemu_adapter_http::control::ControlState>,
    remote_config: Arc<fireemu_adapter_http::remote_config::RemoteConfigStores>,
    pubsub: fireemu_adapter_pubsub::PubSubHandle,
    realtime_database: Arc<Mutex<fireemu_adapter_database::rest::Database>>,
}

fn function_log_input(
    level: &str,
    message: &str,
    function: Option<&str>,
    user: bool,
    fields: serde_json::Map<String, serde_json::Value>,
    timestamp_ms: i64,
) -> fireemu_adapter_logging::LogInput {
    let mut input = fireemu_adapter_logging::LogInput::plain(level, message, timestamp_ms)
        .for_emulator("functions");
    if let Some(function) = function {
        input = input.for_function(function);
    }
    input.user = user;
    input.fields = fields;
    input
}

/// Prints each email action link and SMS code the Auth emulator issues, the way the official
/// emulator's console does (`i  auth: To verify the email address ..., follow this link: ...`),
/// and streams the same line to the Logging emulator for the UI Logs page.
fn auth_notice_sink(
    bus: fireemu_adapter_logging::LogBus,
    clock: Arc<Mutex<VirtualClock>>,
) -> fireemu_adapter_http::identity_toolkit::AuthNoticeSink {
    Arc::new(move |notice| {
        // A same-second revocation is only a trap on a clock that stands still: on one that
        // follows real time the next second comes by itself, as in production.
        if matches!(
            notice,
            fireemu_core_auth::store::CredentialNotice::SameSecondRevocation { .. }
        ) && clock.lock().map_or(true, |clock| clock.is_following())
        {
            return;
        }
        let message = notice.message();
        outln!("  auth: {message}");
        bus.publish(
            &fireemu_adapter_logging::LogInput::plain("info", message, clock_millis(&clock))
                .for_emulator("auth"),
        );
    })
}

fn blocking_auth_selection(
    selection: Option<&crate::config::BlockingFunctionTrigger>,
) -> fireemu_core_functions::manifest::BlockingAuthSelection {
    match selection {
        None => fireemu_core_functions::manifest::BlockingAuthSelection::Disabled,
        Some(trigger) => fireemu_core_functions::manifest::BlockingAuthSelection::Explicit {
            function: trigger.function.clone(),
            region: trigger.region.clone(),
        },
    }
}

/// How long a writer held behind a read lock waits before it is refused, and whether the wait
/// also runs on the virtual clock. Strict follows what production showed (20 s, counted on the
/// virtual clock as well as the wall clock: see `STRICT_CONTENTION_WAIT`); the emulator profile
/// keeps the 15 s wall-clock wait it has always had.
const fn contention_for(
    profile: crate::config::CompatibilityProfile,
) -> (std::time::Duration, bool) {
    match profile {
        crate::config::CompatibilityProfile::Strict => {
            (fireemu_adapter_grpc::local::STRICT_CONTENTION_WAIT, true)
        }
        crate::config::CompatibilityProfile::Emulator => {
            (fireemu_adapter_grpc::local::DEFAULT_CONTENTION_WAIT, false)
        }
    }
}

/// How `signInWithIdp` assertions are verified (`auth.idpAssertions`). Signed assertions
/// (AUTH-FEDERATION owner decision O4) verify OIDC ID tokens with the `auth.idpSigners` keys and
/// refuse every other `IdP` sign-in without them; the fixture `IdP` (owner decision 1396: the
/// development default of both profiles) parses assertions without verifying them. The emulator
/// profile always keeps the official emulator's fixture.
fn idp_assertion_policy(
    profile: crate::config::CompatibilityProfile,
    mode: crate::config::IdpAssertionMode,
    signers: Option<&serde_json::Map<String, serde_json::Value>>,
) -> Result<fireemu_adapter_http::identity_toolkit::IdpAssertionPolicy, String> {
    use crate::config::{CompatibilityProfile, IdpAssertionMode};
    use fireemu_adapter_http::identity_toolkit::{IdpAssertionPolicy, IdpSignerTrust};
    Ok(match (profile, mode) {
        (CompatibilityProfile::Strict, IdpAssertionMode::Signed) => {
            // Validated when the configuration was parsed; a failure here is a configuration bug.
            let trust = signers
                .map(IdpSignerTrust::from_jwks)
                .transpose()
                .map_err(|e| format!("auth.idpSigners: {e}"))?
                .unwrap_or_default();
            IdpAssertionPolicy::SignedOidc(Arc::new(trust))
        }
        (CompatibilityProfile::Emulator, _) | (_, IdpAssertionMode::Fixture) => {
            IdpAssertionPolicy::Fixture
        }
    })
}

/// The bridge's selections, global forwarding switch and forwarding restrictions, as the local
/// configuration gives them.
type BlockingAuthBridgeSettings = (
    fireemu_core_functions::manifest::BlockingAuthSelections,
    bool,
    Option<fireemu_core_functions::manifest::BlockingAuthTokenPolicy>,
);

fn blocking_auth_bridge_settings(cfg: &RuntimeConfig) -> BlockingAuthBridgeSettings {
    let Some(config) = cfg.auth_blocking_functions.as_ref() else {
        return (
            fireemu_core_functions::manifest::BlockingAuthSelections::default(),
            cfg.auth_forward_inbound_credentials,
            None,
        );
    };
    let selections = match &config.triggers {
        None => fireemu_core_functions::manifest::BlockingAuthSelections::default(),
        // The local configuration names beforeCreate and beforeSignIn only; a trigger map it
        // gives replaces the whole selection, as an Admin update's does.
        Some(triggers) => fireemu_core_functions::manifest::BlockingAuthSelections {
            before_create: blocking_auth_selection(triggers.before_create.as_ref()),
            before_sign_in: blocking_auth_selection(triggers.before_sign_in.as_ref()),
            before_send_email: fireemu_core_functions::manifest::BlockingAuthSelection::Disabled,
            before_send_sms: fireemu_core_functions::manifest::BlockingAuthSelection::Disabled,
        },
    };
    let forwarding_restrictions = config.forward_inbound_credentials.map(|value| {
        fireemu_core_functions::manifest::BlockingAuthTokenPolicy {
            id_token: value.id_token,
            access_token: value.access_token,
            refresh_token: value.refresh_token,
        }
    });
    (
        selections,
        cfg.auth_forward_inbound_credentials,
        forwarding_restrictions,
    )
}

/// The banner line about email action codes and SMS codes.
///
/// The emulator routes that list the codes refuse a browser page without the control token, so
/// a person following a flow in a browser is pointed at the Emulator UI's Auth page, which
/// lists them (and their links) through its own privileged front.
pub(crate) fn auth_codes_line(log: bool, ui: Option<&str>) -> String {
    let mut line = if log {
        "  auth codes:       email action links and SMS codes are printed here as they are issued (they are credentials: do not forward this output to CI or shared logs; auth.logActionCodes = false silences them)".to_owned()
    } else {
        "  auth codes:       not printed (auth.logActionCodes = false); read /emulator/v1/projects/{project}/oobCodes and verificationCodes".to_owned()
    };
    if let Some(addr) = ui {
        line = format!(
            "{line}\n                    in a browser, the Emulator UI lists them with their links: http://{addr}/ui/auth"
        );
    }
    line
}

/// The banner note about TOTP and a clock that does not show the wall-clock time.
///
/// TOTP is checked at the emulator clock, as production checks it at its own time, so a code
/// from an authenticator app (which reads the wall clock) only matches while the emulator
/// clock shows the current time. The default clock does; a pinned start or a frozen clock
/// does not, and the note says what to do instead of loosening the check.
pub(crate) fn totp_clock_note(cfg: &RuntimeConfig) -> Option<String> {
    let totp_on = cfg.auth_totp.is_some()
        || cfg
            .effective_auth_mfa()
            .is_some_and(|mfa| mfa.totp_enabled());
    let leaves_wall_time = cfg.clock_start_pinned || cfg.clock_frozen();
    (totp_on && leaves_wall_time).then(|| {
        if cfg.clock_frozen() {
            // A one-off move to now does not help: a still clock leaves the code behind
            // within one 30-second step.
            "  totp clock:       TOTP codes are checked at the emulator clock, which stands still, so codes from an authenticator app do not match; to use one, let the clock follow real time from the current time: POST /v1/sessions/default/clock:resume with {\"syncToRealTime\": true} (Sync to real time on the Runtime page of the Emulator UI), or leave daemon.clockStart and daemon.clock unset (or set daemon.clock = \"realtime\")".to_owned()
        } else {
            "  totp clock:       TOTP codes are checked at the emulator clock, which runs from the pinned daemon.clockStart, not from the current time, so codes from an authenticator app do not match; to use one, leave daemon.clockStart unset, or move the clock to the current time once (Runtime page of the Emulator UI, or POST /v1/sessions/default/clock:set); it then keeps following real time".to_owned()
        }
    })
}

/// The startup line saying whether the clock is frozen or follows real time, and how to switch
/// it while the daemon runs.
pub(crate) fn clock_mode_line(cfg: &RuntimeConfig) -> String {
    if cfg.clock_frozen() {
        "  clock mode: frozen; to follow real time: POST /v1/sessions/default/clock:resume (add {\"syncToRealTime\": true} to jump to the current time) or the Runtime page of the Emulator UI".to_owned()
    } else {
        "  clock mode: following real time; to freeze it: POST /v1/sessions/default/clock:freeze or the Runtime page of the Emulator UI".to_owned()
    }
}

/// The startup notice when neither unsigned custom tokens nor trusted signers are available.
pub(crate) fn custom_token_signer_note(cfg: &RuntimeConfig) -> Option<&'static str> {
    (!cfg.auth_allow_unsigned_custom_tokens && cfg.auth_custom_token_signers.is_none())
    .then_some(
        "  custom tokens:    refused (set auth.customTokenSigners to the service accounts' public JWK sets, or set auth.allowUnsignedCustomTokens to true for the Admin SDK's unsigned emulator tokens)",
    )
}

/// The startup notice of the strict profile's `IdP` assertions: the fixture `IdP` (the
/// development default) and how to restore production's verification, or signed assertions
/// without `IdP` signers, which refuse every OIDC sign-in (SAML responses are verified with each
/// provider's configured certificates).
pub(crate) fn idp_assertion_note(cfg: &RuntimeConfig) -> Option<&'static str> {
    idp_assertion_note_for(
        cfg.profile,
        cfg.auth_idp_assertions,
        cfg.auth_idp_signers.is_some(),
    )
}

fn idp_assertion_note_for(
    profile: crate::config::CompatibilityProfile,
    mode: crate::config::IdpAssertionMode,
    configured: bool,
) -> Option<&'static str> {
    use crate::config::{CompatibilityProfile, IdpAssertionMode};
    match (profile, mode, configured) {
        (CompatibilityProfile::Emulator, _, _) | (_, IdpAssertionMode::Signed, true) => None,
        (CompatibilityProfile::Strict, IdpAssertionMode::Fixture, _) => Some(
            "  identity providers: fixture IdP (assertions and the sign-in widget are accepted unverified, as by the official emulator; set auth.idpAssertions \"signed\" or productionExact for production's verification)",
        ),
        (CompatibilityProfile::Strict, IdpAssertionMode::Signed, false) => Some(
            "  identity providers: OIDC refused (signed assertions accept only signed OIDC ID tokens: set auth.idpSigners to the issuers' public JWK sets); SAML responses are verified with each provider's certificates; the fixture IdP and the built-in providers are refused",
        ),
    }
}

fn assemble_adapters(bound: BoundStartup) -> Result<ServiceAssembly, String> {
    let BoundStartup {
        cfg,
        config_origin,
        only,
        verbosity,
        import,
        export_on_exit,
        write_missing_indexes,
        quiet,
        clock,
        gateway,
        backend,
        text_indexes,
        faults,
        tenancy,
        auth_store,
        registry,
        rules,
        database_rules,
        storage_rules,
        barrier,
        listeners,
        ui_listener,
        ui_note,
        addrs,
        control_token,
        storage_admin_capability,
        app_check,
        app_check_gate,
        callable_trusted_protocol,
        functions_runtime,
        blocking_signer,
    } = bound;
    let Listeners {
        firestore: grpc_listener,
        control: http_listener,
        auth_selected,
        storage: storage_listener,
        functions: functions_listener,
        hosting: hosting_listener,
        eventarc: eventarc_listener,
        tasks: tasks_listener,
        pubsub: pubsub_listener,
        database: database_listener,
        hub: hub_listener,
        logging: logging_listener,
    } = listeners;
    // The Pub/Sub broker: real topic/subscription state served over gRPC. Its seed is the
    // daemon seed with a fixed tag so its message and ack ids never coincide with another
    // subsystem's stream. A published message also reaches subscribed Cloud Functions
    // through the bridge (EVTINFRA-02), when a functions runtime is loaded.
    let pubsub_state = Arc::new(Mutex::new(fireemu_core_pubsub::PubSubState::new(
        cfg.seed ^ 0x5053_5542,
    )));
    // The Realtime Database: one tree per namespace. Its push ids and session ids draw from
    // the daemon seed with its own tag. Without a rules file it follows
    // `database.defaultAccess`: open, as the official emulator, or locked to the `owner`
    // credential (the `productionExact` value; owner decision Q4, ledger 1471).
    let realtime_database = Arc::new(Mutex::new(fireemu_adapter_database::rest::Database::new(
        fireemu_adapter_database::rest::RestOptions {
            limits: fireemu_adapter_database::rest::WRITE_LIMITS,
            rules: match cfg.database_default_access {
                crate::config::DatabaseDefaultAccess::Locked => {
                    fireemu_adapter_database::rest::RulesMode::DenyAll
                }
                crate::config::DatabaseDefaultAccess::Open => {
                    fireemu_adapter_database::rest::RulesMode::AllowAll
                }
            },
            credentials: crate::database_rules::credentials(&cfg, &registry),
            // The owner credential is required under strict or with locked database default access (review RTDB-04 S1); otherwise the emulator profile answers anyone, as the official emulator.
            inspect_needs_owner: cfg.profile == crate::config::CompatibilityProfile::Strict
                || cfg.database_default_access == crate::config::DatabaseDefaultAccess::Locked,
            // Strict answers the REST shapes production was recorded answering where the official emulator differs.
            production_shapes: cfg.profile == crate::config::CompatibilityProfile::Strict,
            ..fireemu_adapter_database::rest::RestOptions::default()
        },
        cfg.seed ^ 0x5254_4442,
    )));
    if let Some(runtime) = &functions_runtime {
        // The local instance region and DNS suffix are trusted runtime defaults, never request
        // input; a 2nd-gen trigger elsewhere is warned about when its manifest loads.
        realtime_database
            .lock()
            .map_err(|_| "the Realtime Database state lock is poisoned".to_owned())?
            .set_change_sink(functions::database_sink(
                runtime,
                &cfg.auth_project,
                functions::LOCAL_DATABASE_LOCATION,
                functions::LOCAL_DATABASE_HOST,
            ));
    }
    // The rules files of `firebase.json`, each in its instance; one that does not load stops
    // the start, as firebase-tools does, and a change is loaded again.
    if !cfg.database_rules_resolved.is_empty() {
        let loaded = crate::database_rules::load_initial(
            &realtime_database,
            &cfg.database_rules_resolved,
            clock_millis(&clock),
        )?;
        let database_clock = clock.clone();
        crate::database_rules::start_reload_supervisors(
            &realtime_database,
            &cfg.database_rules_resolved,
            &loaded,
            &(Arc::new(move || clock_millis(&database_clock))
                as Arc<dyn Fn() -> i64 + Send + Sync>),
        );
    }
    {
        // Without a retry policy production redelivers as soon as possible, which is the default
        // here too. `pubsub.pushMinimumRedeliveryIntervalMillis` is the opt-in protection against
        // re-requesting a failing push endpoint with no interval at all.
        let mut state = pubsub_state
            .lock()
            .map_err(|_| "the Pub/Sub state lock is poisoned".to_owned())?;
        state.set_push_minimum_redelivery_interval(
            fireemu_core_types::time::LogicalDuration::from_millis(
                cfg.pubsub_push_minimum_redelivery_interval_millis,
            ),
        );
    }
    // The client only sees production's (or the official emulator's) refusal, which does not
    // say how to load rules.
    let (denial_log, denial_flush) = match (!quiet && cfg.rules_denial_log).then(denial_line_writer)
    {
        Some((log, flush)) => (Some(log), Some(flush)),
        None => (None, None),
    };
    if !quiet {
        storage_rules
            .registry
            .set_no_rules_notice(fireemu_adapter_http::storage::NoRulesNotice(Arc::new(
                |event| errln!("{}", storage_no_rules_warning(event)),
            )));
        // The adapter notes an undeclared bucket under the strict profile only.
        storage_rules.registry.set_unknown_bucket_notice(
            fireemu_adapter_http::storage::NoRulesNotice(Arc::new(|event| {
                errln!("{}", storage_unknown_bucket_note(event));
            })),
        );
        // The client sees production's 403, which does not say which rule refused.
        if let Some(log) = &denial_log {
            storage_rules
                .registry
                .set_denial_log(fireemu_adapter_http::storage::StorageDenialLog(log.clone()));
        }
    }
    // The buckets the deployed Storage triggers name exist for the strict profile, as in production.
    if let Some(runtime) = &functions_runtime {
        storage_rules
            .registry
            .set_trigger_buckets(functions::storage_trigger_buckets(runtime.manifest()));
    }
    let pubsub_resources = if pubsub_listener.is_some() {
        if let Some(runtime) = &functions_runtime {
            let resources = functions::function_pubsub_resources(
                runtime.project(),
                runtime.manifest(),
                functions::subscription_naming(cfg.profile),
                cfg.profile,
            )?;
            let mut state = pubsub_state
                .lock()
                .map_err(|_| "the Pub/Sub state lock is poisoned".to_owned())?;
            functions::provision_function_pubsub_resources(&mut state, &resources)?;
            resources
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };
    let pubsub_bridge: Option<Arc<dyn fireemu_adapter_pubsub::TopicDelivery>> =
        functions_runtime.as_ref().map(|r| {
            Arc::new(functions::PubSubBridge::new(r.clone()))
                as Arc<dyn fireemu_adapter_pubsub::TopicDelivery>
        });
    pubsub_state
        .lock()
        .map_err(|_| "the Pub/Sub state lock is poisoned".to_owned())?
        .set_project_numbers(crate::pubsub_project_numbers(&cfg))
        .map_err(|e| e.to_string())?;
    let pubsub_handle = configured_pubsub_handle(
        fireemu_adapter_pubsub::PubSubHandle::new(
            pubsub_state.clone(),
            clock.clone(),
            pubsub_bridge,
        ),
        &cfg,
    );
    // Under the strict profile a first-generation schedule's occurrence also puts its message on the job's topic, as Cloud
    // Scheduler does; without a Pub/Sub listener there is no topic and nothing to publish to.
    if functions::publishes_schedule_messages(pubsub_listener.is_some(), cfg.profile) {
        if let Some(runtime) = &functions_runtime {
            runtime.set_schedule_topic_publisher(Arc::new(
                functions::PubSubSchedulePublisher::new(pubsub_handle.clone(), runtime.project()),
            ));
        }
    }
    let auth_policy = service_admission(
        app_check_gate.as_ref(),
        "auth",
        only.app_check_mode(&cfg.app_check, crate::config::AppCheckService::Auth),
    );
    let firestore_policy = service_admission(
        app_check_gate.as_ref(),
        "firestore",
        only.app_check_mode(&cfg.app_check, crate::config::AppCheckService::Firestore),
    );
    let storage_policy = service_admission(
        app_check_gate.as_ref(),
        "storage",
        only.app_check_mode(&cfg.app_check, crate::config::AppCheckService::Storage),
    );
    let log_bus = fireemu_adapter_logging::LogBus::new();
    // Auth user events reach the functions runtime after each Auth request.
    // This adapter-level gate is also shared with the export seam so an Auth export cannot
    // capture stores and Blocking Functions settings from different logical generations.
    let auth_operation_gate = Arc::new(Mutex::new(()));
    // Validated when the configuration was parsed; a failure here is a configuration bug.
    let custom_token_trust = cfg
        .auth_custom_token_signers
        .as_ref()
        .map(|signers| {
            fireemu_adapter_http::identity_toolkit::CustomTokenTrust::from_jwks(signers)
                .map(Arc::new)
        })
        .transpose()
        .map_err(|e| format!("auth.customTokenSigners: {e}"))?;
    let idp_assertions = idp_assertion_policy(
        cfg.profile,
        cfg.auth_idp_assertions,
        cfg.auth_idp_signers.as_ref(),
    )?;
    let auth = Arc::new(AuthState {
        store: auth_store.clone(),
        clock: clock.clone(),
        wall_clock: None,
        totp_extension_enabled: cfg.auth_totp.is_some(),
        reveal_totp_codes: cfg.auth_totp_reveal_codes,
        barrier: Some(barrier.clone()),
        events: functions_runtime.as_ref().map(functions::auth_sink),
        notices: (cfg.auth_log_action_codes && !quiet)
            .then(|| auth_notice_sink(log_bus.clone(), clock.clone())),
        blocking: match functions_runtime.as_ref() {
            Some(runtime) => {
                let (selections, forward, restrictions) = blocking_auth_bridge_settings(&cfg);
                functions::check_blocking_auth_selections(runtime.manifest(), &selections)
                    .map_err(|error| format!("auth.blockingFunctions: {error}"))?;
                Some(Arc::new(
                    functions::BlockingAuthBridge::try_new_with_selections_and_forwarding_policy(
                        runtime.clone(),
                        selections,
                        forward,
                        restrictions,
                    )
                    .map_err(|error| format!("auth.blockingFunctions: {error}"))?
                    .for_profile(cfg.profile)
                    .with_production_token(
                        blocking_signer.clone().map(|s| s as Arc<dyn IdTokenSigner>),
                    ),
                )
                    as Arc<
                        dyn fireemu_adapter_http::identity_toolkit::AuthBlockingHook,
                    >)
            }
            None if cfg.auth_blocking_functions.is_some() => {
                return Err(
                    "auth.blockingFunctions requires a running Functions runtime".to_owned(),
                )
            }
            None => None,
        },
        operation_gate: auth_operation_gate.clone(),
        control_token: Some(control_token.clone()),
        registry: Some(registry.clone()),
        allow_routed_projects: cfg.profile == crate::config::CompatibilityProfile::Emulator,
        stateless_refresh_tokens: cfg.profile == crate::config::CompatibilityProfile::Emulator,
        idp_continuations: if cfg.profile == crate::config::CompatibilityProfile::Strict {
            fireemu_adapter_http::identity_toolkit::IdpContinuationPolicy::LocalBounded
        } else {
            fireemu_adapter_http::identity_toolkit::IdpContinuationPolicy::Disabled
        },
        query_limits: match cfg.profile {
            crate::config::CompatibilityProfile::Emulator => {
                fireemu_adapter_http::identity_toolkit::AuthQueryLimits::EmulatorUnbounded
            }
            crate::config::CompatibilityProfile::Strict => {
                fireemu_adapter_http::identity_toolkit::AuthQueryLimits::ProductionBounded
            }
        },
        client_api_key: match cfg.profile {
            crate::config::CompatibilityProfile::Emulator if cfg.auth_require_client_api_key => {
                fireemu_adapter_http::identity_toolkit::ClientApiKeyPolicy::EmulatorRequired
            }
            crate::config::CompatibilityProfile::Emulator => {
                fireemu_adapter_http::identity_toolkit::ClientApiKeyPolicy::Optional
            }
            crate::config::CompatibilityProfile::Strict => {
                fireemu_adapter_http::identity_toolkit::ClientApiKeyPolicy::Required
            }
        },
        fake_custom_token_expiry: match cfg.profile {
            crate::config::CompatibilityProfile::Emulator => {
                fireemu_adapter_http::identity_toolkit::FakeCustomTokenExpiry::Ignore
            }
            crate::config::CompatibilityProfile::Strict => {
                fireemu_adapter_http::identity_toolkit::FakeCustomTokenExpiry::Reject
            }
        },
        custom_token_trust,
        allow_unsigned_custom_tokens: cfg.auth_allow_unsigned_custom_tokens,
        caller_times: cfg.caller_times,
        idp_assertions,
        tenancy: Some(tenancy.clone()),
        app_check: app_check.clone(),
        app_check_policy: auth_policy,
    });
    // A fault plan that moves the clock wakes the functions runtime like the clock
    // route does.
    let clock_observer: Option<Arc<dyn Fn() + Send + Sync>> = functions_runtime.as_ref().map(|r| {
        let r = r.clone();
        Arc::new(move || r.on_clock_changed()) as Arc<dyn Fn() + Send + Sync>
    });
    if let Some(observer) = &clock_observer {
        backend.set_clock_observer(observer.clone());
    }
    let storage = storage_state(
        &cfg,
        &crate::spill_root(),
        &clock,
        &registry,
        &tenancy,
        &storage_rules.registry,
        functions_runtime
            .as_ref()
            .map(|r| functions::storage_sink(r, &tenancy)),
        &backend,
        &faults,
        clock_observer,
        storage_policy,
        storage_admin_capability.clone(),
        control_token.clone(),
    )?;
    // Managed export and import (the Firestore Admin API) write to and read from this
    // Storage emulator.
    backend
        .admin()
        .set_managed_storage(Arc::new(crate::managed_storage::StorageBridge::new(
            storage.clone(),
        )));
    if let Some(runtime) = &functions_runtime {
        // The console and the control API call a function that is not public as the project
        // owner, with the control token.
        runtime.set_owner_token(control_token.clone());
        runtime.set_faults(faults.for_project(runtime.project()));
        let verifier = Arc::new(callable_auth_verifier(&auth_store, &clock, &registry));
        runtime.set_callable_auth_verifier(verifier.clone());
        if let Some(gate) = &app_check_gate {
            // The callable baseline is `unenforced`: the daemon classifies and records
            // every callable token, and the callable's own `enforceAppCheck` decides
            // (specification section 13.4). The Auth verifier is a dedicated enforcer that
            // never evaluates a rule: it exists to verify the ID token against the target
            // project's users on the virtual clock, which is required whether or not
            // Security Rules are enforced at all.
            // The service label is the core's own constant: counters group callable
            // observations by function name for exactly this label (section 15).
            let policy = service_admission(
                Some(gate),
                fireemu_core_app_check::observe::FUNCTIONS_SERVICE,
                fireemu_core_app_check::verify::BaselineMode::Unenforced,
            )
            .ok_or_else(|| "the callable App Check policy is unavailable".to_owned())?;
            runtime.set_callable_trust(Arc::new(
                fireemu_adapter_functions::callable::CallableTrust::new(
                    policy,
                    verifier,
                    runtime.project(),
                ),
            ));
        }
    }
    // Shared by the Firestore enforcer, whose end-user Listen streams hold it, and the control
    // route that fires it.
    let listen_expiry = fireemu_adapter_grpc::rules::ListenExpiry::default();
    let mut control = control_state(
        &cfg,
        &clock,
        &rules,
        &database_rules,
        &storage_rules.registry,
        &backend,
        &auth_store,
        &storage,
        functions_runtime.as_ref(),
        control_token.clone(),
        faults.clone(),
        text_indexes.clone(),
        &registry,
        tenancy.clone(),
        app_check_gate.clone(),
        &pubsub_state,
        &pubsub_handle,
        &pubsub_resources,
        &realtime_database,
        (cfg.rules_enforced && only.firestore).then(|| listen_expiry.clone()),
        only.firestore
            && matches!(
                cfg.index_policy(),
                fireemu_core_firestore::index::IndexValidationPolicy::Production
                    | fireemu_core_firestore::index::IndexValidationPolicy::ProductionReport
            ),
    );
    let remote_config = fireemu_adapter_http::server::remote_config_stores(&control);
    control
        .snapshot_hooks
        .push(Arc::new(crate::snapshots::RemoteConfig(
            remote_config.clone(),
        )));
    control
        .resource_hooks
        .push(Arc::new(crate::resources::RemoteConfig(
            remote_config.clone(),
        )));
    let remote_config_for_reset = remote_config.clone();
    control
        .reset_hooks
        .push(Arc::new(move || remote_config_for_reset.reset()));
    let control = Arc::new(control);
    Ok(ServiceAssembly {
        listen_expiry,
        denial_log,
        denial_flush,
        log_bus,
        cfg,
        config_origin,
        only,
        verbosity,
        import,
        export_on_exit,
        write_missing_indexes,
        quiet,
        clock,
        gateway,
        backend,
        auth_store,
        registry,
        rules,
        database_rules,
        listeners: Listeners {
            firestore: grpc_listener,
            control: http_listener,
            auth_selected,
            storage: storage_listener,
            functions: functions_listener,
            hosting: hosting_listener,
            eventarc: eventarc_listener,
            tasks: tasks_listener,
            pubsub: pubsub_listener,
            database: database_listener,
            hub: hub_listener,
            logging: logging_listener,
        },
        ui_listener,
        ui_note,
        addrs,
        control_token,
        storage_admin_capability,
        app_check,
        callable_trusted_protocol,
        functions_runtime,
        firestore_policy,
        auth,
        auth_operation_gate,
        storage,
        control,
        remote_config,
        pubsub: pubsub_handle,
        realtime_database,
    })
}

/// The enforcer that verifies a callable Function's ID token. It keeps the full ID token
/// verification in both profiles: it never takes the profile's acceptance or
/// `auth.allowUnsignedIdTokens`, so an unsigned mock token is not a callable identity (the
/// setting is for the Security Rules surfaces).
fn callable_auth_verifier(
    auth_store: &Arc<Mutex<fireemu_core_auth::store::AuthStore>>,
    clock: &Arc<Mutex<VirtualClock>>,
    registry: &Arc<fireemu_core_auth::store::AuthRegistry>,
) -> RulesEnforcer {
    RulesEnforcer::new(
        Arc::new(RulesetSlot::default()),
        auth_store.clone(),
        clock.clone(),
    )
    .with_registry(registry.clone())
}

/// The warning printed the first time a client request to a database is refused because no
/// Firestore Security Rules are loaded for it, and once when further ones are suppressed.
fn firestore_no_rules_warning(event: NoticeEvent<'_>) -> String {
    let database = match event {
        NoticeEvent::First(database) => database,
        NoticeEvent::Suppressed => {
            return format!(
                "warning: firestore: further no-rules warnings are suppressed ({} databases were reported)",
                NoticeLimit::LIMIT
            )
        }
    };
    // `firestore.rules`, `rules.source` and `PUT /v1/rules` all load the `(default)` database's
    // ruleset; another database needs its own.
    let how_to_load = if database == fireemu_core_types::ids::DatabaseId::DEFAULT {
        "set firestore.rules in firebase.json, rules.source in fireemu.toml, or PUT /v1/rules"
            .to_owned()
    } else {
        format!("declare the database with its own rules file in the firestore array of firebase.json, or PUT /emulator/v1/projects/{{project}}/databases/{database}:securityRules")
    };
    format!(
        "warning: firestore: a client request to database {database:?} was refused with PERMISSION_DENIED because no Security Rules are loaded for it (the strict profile refuses client requests without rules, as production does); {how_to_load}. Reported once per database."
    )
}

/// The warning printed the first time an end-user request on a bucket is refused because no
/// Storage Rules are loaded for it, and once when further ones are suppressed.
fn storage_no_rules_warning(event: NoticeEvent<'_>) -> String {
    let bucket = match event {
        NoticeEvent::First(bucket) => bucket,
        NoticeEvent::Suppressed => {
            return format!(
            "warning: storage: further no-rules warnings are suppressed ({} buckets were reported)",
            NoticeLimit::LIMIT
        )
        }
    };
    format!(
        "warning: storage: an end-user request on bucket {bucket:?} was refused because no Storage Rules are loaded for it; set storage.rules in firebase.json or fireemu.toml. Reported once per bucket."
    )
}

/// The note for the first write to a bucket nothing declared (strict profile).
fn storage_unknown_bucket_note(event: NoticeEvent<'_>) -> String {
    let bucket = match event {
        NoticeEvent::First(bucket) => bucket,
        NoticeEvent::Suppressed => {
            return format!(
                "note: storage: further undeclared-bucket notes are suppressed ({} buckets were reported)",
                NoticeLimit::LIMIT
            )
        }
    };
    format!(
        "note: storage: an object was written to bucket {bucket:?}, which is not a default bucket of the project, a firebase.json storage target, imported data or listed in storage.buckets. Production would answer 404 unless that bucket exists, so check the name; list it in storage.buckets to silence this note, or set storage.undeclaredBuckets to \"refuse\" to answer 404 for such a bucket as production does. Reported once per bucket."
    )
}

/// How many denial lines wait for stderr before further ones are dropped.
const DENIAL_LINE_QUEUE: usize = 1024;

/// Waits, for at most [`DENIAL_FLUSH_LIMIT`], until the denial lines queued so far are written.
type DenialFlush = Arc<dyn Fn() + Send + Sync>;

/// How long the shutdown waits for queued denial lines: a stderr nobody reads must not hold
/// the exit.
const DENIAL_FLUSH_LIMIT: std::time::Duration = std::time::Duration::from_secs(2);

enum DenialLine {
    Line(String),
    Flush(std::sync::mpsc::SyncSender<()>),
}

/// The line that reports `missed` dropped denial lines, if any were dropped.
fn dropped_denials_note(missed: u64) -> Option<String> {
    (missed > 0).then(|| {
        format!(
            "note: {missed} Security Rules denial line(s) were dropped while stderr was not read"
        )
    })
}

/// The denial log of `rules.denialLog`: each denial is formatted where it is decided, which
/// can be under a database or store lock, and written to stderr by a thread of its own, so a
/// stderr nobody reads never blocks a request. Past [`DENIAL_LINE_QUEUE`] waiting lines,
/// further ones are dropped and counted, and the count is printed with the next line written.
/// The flush is called at shutdown so the lines of a run that just ended are not lost.
fn denial_line_writer() -> (fireemu_core_rules::denial::DenialLog, DenialFlush) {
    use std::sync::atomic::{AtomicU64, Ordering};
    let (sender, receiver) = std::sync::mpsc::sync_channel::<DenialLine>(DENIAL_LINE_QUEUE);
    let dropped = Arc::new(AtomicU64::new(0));
    let counted = dropped.clone();
    let spawned = std::thread::Builder::new()
        .name("fireemu-denial-log".to_owned())
        .spawn(move || {
            for message in receiver {
                match message {
                    DenialLine::Line(line) => {
                        if let Some(note) = dropped_denials_note(counted.swap(0, Ordering::Relaxed))
                        {
                            errln!("{note}");
                        }
                        errln!("note: {line}");
                    }
                    DenialLine::Flush(done) => {
                        let _ = done.send(());
                    }
                }
            }
        });
    if spawned.is_err() {
        return (Arc::new(|_| {}), Arc::new(|| {}));
    }
    let flusher = sender.clone();
    let log: fireemu_core_rules::denial::DenialLog = Arc::new(move |denial| {
        if sender.try_send(DenialLine::Line(denial.summary())).is_err() {
            dropped.fetch_add(1, Ordering::Relaxed);
        }
    });
    let flush: DenialFlush = Arc::new(move || {
        let deadline = std::time::Instant::now() + DENIAL_FLUSH_LIMIT;
        let (done, written) = std::sync::mpsc::sync_channel(1);
        let mut marker = DenialLine::Flush(done);
        // The queue may be full while stderr drains: retry the marker until the deadline.
        loop {
            match flusher.try_send(marker) {
                Ok(()) => break,
                Err(std::sync::mpsc::TrySendError::Full(back)) => {
                    if std::time::Instant::now() >= deadline {
                        return;
                    }
                    marker = back;
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(std::sync::mpsc::TrySendError::Disconnected(_)) => return,
            }
        }
        let _ = written.recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()));
    });
    (log, flush)
}

/// The Firestore enforcer's settings that follow from the compatibility profile.
fn firestore_profile_settings(
    enforcer: RulesEnforcer,
    cfg: &crate::config::RuntimeConfig,
) -> RulesEnforcer {
    enforcer
        .with_token_semantics(TokenSemantics::Firestore)
        .with_token_policy(RulesTokenPolicy::new(
            cfg.token_acceptance,
            cfg.auth_allow_unsigned_id_tokens,
        ))
        .with_allow_cross_project_id_tokens(cfg.auth_allow_cross_project_id_tokens)
        .with_refusal_without_ruleset(cfg.refuse_without_ruleset)
        .with_end_user_transactions(cfg.end_user_transactions)
        .with_official_query_answers(cfg.profile.official_query_answers())
        .with_listen_stream_lifetime(cfg.listen_stream_lifetime)
}

fn assemble_suite(assembly: ServiceAssembly, exec_mode: bool) -> Result<ReadySuite, String> {
    let ServiceAssembly {
        listen_expiry,
        denial_log,
        denial_flush,
        log_bus,
        cfg,
        config_origin,
        only,
        verbosity,
        import,
        export_on_exit,
        write_missing_indexes,
        quiet,
        clock,
        gateway,
        backend,
        auth_store,
        registry,
        rules,
        database_rules,
        listeners,
        ui_listener,
        ui_note,
        addrs,
        control_token,
        storage_admin_capability,
        app_check,
        callable_trusted_protocol,
        functions_runtime,
        firestore_policy,
        auth,
        auth_operation_gate,
        storage,
        control,
        remote_config,
        pubsub,
        realtime_database,
    } = assembly;
    let http_addr = addrs.control;
    let hub_addr = addrs.hub;
    let ui_addr = addrs.ui;

    // The Emulator Hub's locator file lives as long as this scope: dropping it removes
    // the file, so a clean exit on either signal path leaves no stale discovery behind.
    // The export seam: one object that owns everything an export reads, shared by the
    // Hub's route, `emulators:export` and `--export-on-exit`.
    let mut omitted_running_services = Vec::new();
    if addrs.tasks.is_some() {
        omitted_running_services.push("tasks".to_owned());
    }
    if addrs.eventarc.is_some() {
        omitted_running_services.push("eventarc".to_owned());
    }
    if app_check.is_some()
        && (cfg.app_check.enabled
            || (only.appcheck && !only.firestore && !only.auth && !only.storage && !only.database))
    {
        omitted_running_services.push("appcheck".to_owned());
    }
    let exporter = Arc::new(Exporter {
        backend: backend.clone(),
        auth: registry.clone(),
        storage: storage.clone(),
        clock: clock.clone(),
        project: cfg.auth_project.clone(),
        // The Realtime Database is exported and imported only while it is served.
        products: import_export::Products {
            database: addrs.database.is_some(),
            ..import_export::Products::from(&only)
        },
        blocking: auth.blocking.clone(),
        auth_operation_gate,
        database: realtime_database.clone(),
        pubsub: addrs.pubsub.is_some().then(|| pubsub.clone()),
        remote_config: remote_config.clone(),
        omitted_running_services,
    });
    // The import happens before the command starts and before the banner claims the
    // suite is ready: a run that cannot install its fixture must not run at all.
    let import = import.filter(|dir| {
        let Some(reason) = import_export::nothing_to_import(dir, export_on_exit.as_deref()) else {
            return true;
        };
        if !quiet {
            errln!("note: --import {}: {reason}", dir.display());
        }
        false
    });
    if let Some(dir) = &import {
        let storage_spill = if exporter.products.storage && cfg.storage_spill_object_bytes.is_some()
        {
            storage
                .store
                .lock()
                .map_err(|_| "the Storage store lock is poisoned".to_owned())?
                .spill_config()
        } else {
            None
        };
        let prepared = import_export::prepare(
            dir,
            exporter.products,
            &cfg.auth_project,
            cfg.profile != crate::config::CompatibilityProfile::Strict,
            cfg.storage_max_object_bytes,
            storage_spill.as_ref(),
        )
        .map_err(|e| format!("--import {}: {e}", dir.display()))?;
        if !quiet {
            for notice in &prepared.notices {
                errln!("note: --import {}: {notice}", dir.display());
            }
        }
        let summary = prepared.summary();
        import_export::apply(prepared, &exporter.endpoints())
            .map_err(|e| format!("--import {}: {e}", dir.display()))?;
        if !quiet {
            outln!("  imported: {} ({summary})", dir.display());
        }
        if !quiet {
            for warning in import_export::import_limit_warnings(&exporter.endpoints()) {
                errln!("warning: --import {}: {warning}", dir.display());
            }
        }
    }
    // Startup configuration is the final layer over imported Auth state. The import remains
    // authoritative when the corresponding setting was not explicitly configured.
    // Explicit settings override imported values; tenant declarations remain the final layer.
    auth_startup::apply_post_import(
        &cfg,
        &registry,
        (!quiet).then_some(|id: &str| {
            errln!(
                "warning: auth.tenants: the imported tenant {id:?} is used and its declared settings are ignored (an --import is authoritative for a tenant of the same id)"
            );
        }),
    )?;
    let locator_env = child_environment(
        &cfg,
        &only,
        &addrs,
        &control_token,
        &storage_admin_capability,
    )
    .into_iter()
    .collect::<std::collections::BTreeMap<_, _>>();
    let hub_state = Arc::new(hub::HubState {
        project: cfg.auth_project.clone(),
        addr: hub_addr.unwrap_or(http_addr),
        emulators: hub_emulators(&addrs),
        functions: functions_runtime.clone(),
        export: Some(exporter.clone() as Arc<dyn hub::ExportRunner>),
        control_token: control_token.clone(),
        control_url: format!("http://{}", addrs.control),
        environment: locator_env,
    });
    let locator = hub_addr.map(|_| {
        let (locator, note) = hub::Locator::write(&hub_state);
        if let (Some(note), false) = (note, quiet) {
            errln!("note: {note}");
        }
        locator
    });
    if !quiet {
        print_banner(
            &cfg,
            if exec_mode { "exec" } else { "up" },
            &config_origin,
            &addrs,
            &only,
            verbosity,
            write_missing_indexes.as_ref(),
            functions_runtime.as_deref(),
        );
        if let Some(state) = &app_check {
            outln!(
            "  app check:        exchanges {}   FIREEMU_APP_CHECK_EMULATOR_HOST={http_addr}   JWKS: http://{http_addr}/v1/jwks (kid {})",
            cfg.app_check.exchange_summary(),
            state.kid_for_banner()
        );
            if only.app_check_included_by_services(&cfg.app_check) {
                outln!("  note: the verifier is included although --only names neither appcheck nor functions, because appCheck.services configures a selected product; add appcheck to --only to silence this");
            }
            outln!(
            "  app check modes:  auth={} firestore={} storage={}   (Firestore covers unary gRPC, REST, Write/Listen streams and WebChannel; Storage covers resumable uploads too){}",
            only.app_check_mode(&cfg.app_check, crate::config::AppCheckService::Auth),
            only.app_check_mode(&cfg.app_check, crate::config::AppCheckService::Firestore),
            only.app_check_mode(&cfg.app_check, crate::config::AppCheckService::Storage),
            if callable_trusted_protocol {
                "\n  app check callables: the trusted callable protocol is active; enforceAppCheck is honoured per function"
            } else {
                ""
            },
        );
        }
        if let Some(addr) = ui_addr {
            outln!("  ui:               http://{addr}/ui");
        }
        if let Some(note) = ui_note {
            outln!("{note}");
        }
        if addrs.firestore.is_some() {
            print_rules_status(&cfg, rules.snapshot().is_ok_and(|r| r.is_loaded()));
        }
        if addrs.auth.is_some() {
            outln!(
                "{}",
                auth_codes_line(
                    cfg.auth_log_action_codes,
                    ui_addr.map(|addr| addr.to_string()).as_deref()
                )
            );
            if let Some(note) = totp_clock_note(&cfg) {
                outln!("{note}");
            }
        }
        if let Some(runtime) = &functions_runtime {
            let names: Vec<&str> = runtime
                .manifest()
                .functions
                .iter()
                .map(|f| f.name.as_str())
                .collect();
            outln!("  functions loaded: {}", names.join(", "));
        }
        if verbosity == Verbosity::Debug {
            outln!("  resolved config:  {:?}", RedactedRuntimeConfig(&cfg));
            outln!("  selection:        {only:?}");
        }
    }

    if addrs.ui.is_some() {
        control.storage_rules.set_request_traces(true);
    }
    let enforcer = cfg.rules_enforced.then(|| {
        let enforcer = RulesEnforcer::new(rules.clone(), auth_store.clone(), clock.clone());
        let enforcer = firestore_profile_settings(enforcer, &cfg)
            .with_listen_expiry(listen_expiry)
            // The UI's Rules page lists the decided requests: with the UI on, keep them from the
            // first request rather than from the page's first read.
            .with_request_traces(addrs.ui.is_some())
            .with_registry(registry.clone())
            .with_database_rules(database_rules.clone())
            .with_runtime_database_rules(control.runtime_database_rules.clone());
        // The client only sees production's denial, which does not say that nothing is loaded
        // or which rule refused.
        Arc::new(if quiet {
            enforcer
        } else {
            let enforcer = enforcer.with_no_ruleset_notice(Arc::new(|event| {
                errln!("{}", firestore_no_rules_warning(event));
            }));
            match &denial_log {
                Some(log) => enforcer.with_denial_log(log.clone()),
                None => enforcer,
            }
        })
    });
    let mut service = GatewayService::local(gateway.clone(), backend.clone());
    if let Some(e) = &enforcer {
        service = service.with_rules(e.clone());
    }
    if let Some(policy) = &firestore_policy {
        service = service.with_app_check(policy.clone());
    }
    let rest = Arc::new(RestState {
        local: backend.clone(),
        gateway: Arc::new(gateway),
        rules: enforcer,
        app_check: firestore_policy,
        control_token: Some(control_token.clone()),
    });
    Ok(ReadySuite {
        denial_flush,
        log_bus,
        cfg,
        only,
        quiet,
        export_on_exit,
        write_missing_indexes,
        clock,
        backend,
        auth,
        storage,
        control,
        remote_config,
        app_check,
        functions_runtime,
        exporter,
        hub_state,
        locator,
        addrs,
        control_token,
        storage_admin_capability,
        listeners,
        ui_listener,
        firestore_service: service,
        rest,
        pubsub,
        realtime_database,
    })
}

struct ReadySuite {
    denial_flush: Option<DenialFlush>,
    cfg: RuntimeConfig,
    only: Selection,
    quiet: bool,
    export_on_exit: Option<PathBuf>,
    write_missing_indexes: Option<super::MissingIndexesOutput>,
    clock: Arc<Mutex<VirtualClock>>,
    backend: Arc<LocalBackend>,
    auth: Arc<AuthState>,
    storage: Arc<fireemu_adapter_http::storage::StorageState>,
    control: Arc<fireemu_adapter_http::control::ControlState>,
    remote_config: Arc<fireemu_adapter_http::remote_config::RemoteConfigStores>,
    app_check: Option<Arc<fireemu_adapter_http::app_check::AppCheckState>>,
    functions_runtime: Option<Arc<fireemu_adapter_functions::runtime::FunctionsRuntime>>,
    log_bus: fireemu_adapter_logging::LogBus,
    exporter: Arc<Exporter>,
    hub_state: Arc<hub::HubState>,
    locator: Option<hub::Locator>,
    addrs: BoundAddrs,
    control_token: String,
    storage_admin_capability: String,
    listeners: Listeners,
    ui_listener: Option<tokio::net::TcpListener>,
    firestore_service: GatewayService,
    rest: Arc<RestState>,
    pubsub: fireemu_adapter_pubsub::PubSubHandle,
    realtime_database: Arc<Mutex<fireemu_adapter_database::rest::Database>>,
}

async fn serve_suite(
    ready: ReadySuite,
    exec: Option<ExecPlan>,
    mut stops: StopRequests,
    ready_file: Option<PathBuf>,
    seed_command: Option<String>,
    seed_ready_file: Option<PathBuf>,
    owner_stdin: bool,
) -> Result<i32, String> {
    let ReadySuite {
        denial_flush,
        log_bus,
        cfg,
        only,
        quiet,
        export_on_exit,
        write_missing_indexes,
        clock,
        backend,
        auth,
        storage,
        control,
        remote_config,
        app_check,
        functions_runtime,
        exporter,
        hub_state,
        locator,
        addrs,
        control_token,
        storage_admin_capability,
        listeners,
        ui_listener,
        firestore_service,
        rest,
        pubsub,
        realtime_database,
    } = ready;
    // A second stop signal ends the process at once, whatever the daemon is doing (the start,
    // the export on exit, the command's cleanup, the Functions shutdown).
    let Listeners {
        firestore: grpc_listener,
        control: http_listener,
        auth_selected: _,
        storage: storage_listener,
        functions: functions_listener,
        hosting: hosting_listener,
        eventarc: eventarc_listener,
        tasks: tasks_listener,
        pubsub: pubsub_listener,
        database: database_listener,
        hub: hub_listener,
        logging: logging_listener,
    } = listeners;
    let mut servers = tokio::task::JoinSet::<(&'static str, String)>::new();
    macro_rules! spawn_server {
        ($name:literal, $future:expr) => {
            let future = $future;
            servers.spawn(async move { ($name, format!("{:?}", future.await)) });
        };
    }
    if let Some(listener) = grpc_listener {
        spawn_server!(
            "gRPC",
            serve_multiplexed(
                listener,
                // The Firestore Admin and long-running-operation services share the port.
                fireemu_adapter_grpc::admin::grpc::AdminRouter::new(
                    FirestoreServer::new(firestore_service)
                        .max_decoding_message_size(
                            fireemu_adapter_grpc::serve::MAX_GRPC_MESSAGE_BYTES,
                        )
                        // Not a catalog limit: the request bound is FS-LIMIT-API-REQUEST-BYTES,
                        // the response bound is a local memory guard.
                        .max_encoding_message_size(
                            fireemu_adapter_grpc::serve::MAX_GRPC_RESPONSE_BYTES,
                        ),
                    rest.clone(),
                ),
                rest.clone(),
            )
        );
    }
    spawn_server!(
        "HTTP",
        fireemu_adapter_http::server::serve_with_control_and_remote_config(
            http_listener,
            auth.clone(),
            control.clone(),
            remote_config.clone(),
        )
    );
    if let Some(listener) = storage_listener {
        fireemu_adapter_http::storage_server::BODY_BUDGET
            .set_limit(cfg.storage_buffered_body_budget_bytes);
        spawn_server!(
            "Storage",
            fireemu_adapter_http::storage_server::serve_storage(listener, storage.clone())
        );
    }
    if let Some(listener) = hub_listener {
        spawn_server!("Emulator Hub", hub::serve(listener, hub_state.clone()));
    }
    let mut hosting_info = None;
    if !hosting_listener.is_empty() {
        let configs = cfg.hosting.clone().unwrap_or_default();
        let emulators = serde_json::Value::Object(hub_emulators(&addrs).into_iter().filter(|entry| matches!(entry.name, "auth"|"firestore"|"functions"|"storage"|"database")).map(|entry| (entry.name.to_owned(), serde_json::json!({"host":entry.addr.ip().to_string(),"port":entry.addr.port(),"hostAndPort":entry.addr.to_string()}))).collect());
        let mode = crate::hosting::Mode {
            strict: matches!(cfg.profile, crate::config::CompatibilityProfile::Strict),
            default_cache_control: cfg.hosting_cache_control
                == crate::config::HostingCacheControl::Production,
            client_country: cfg.hosting_client_country
                == crate::config::HostingClientCountry::Honoured,
        };
        if configs.len() != hosting_listener.len() {
            return Err("Hosting site configuration/listener count mismatch".to_owned());
        }
        let mut prepared_sites = Vec::with_capacity(configs.len());
        for (config, listener) in configs.into_iter().zip(hosting_listener) {
            let prepared = crate::hosting::prepare(
                config.clone(),
                cfg.auth_project.clone(),
                addrs.functions,
                emulators.clone(),
                mode,
            )?;
            if hosting_info.is_none() {
                hosting_info = Some(fireemu_adapter_ui::HostingInfo {
                    addr: listener
                        .local_addr()
                        .map_err(|error| error.to_string())?
                        .to_string(),
                    public_root: prepared.public_root().to_owned(),
                    public_exists: prepared.public_exists(),
                    config: config.data().clone(),
                });
            }
            prepared_sites.push((config.site().map(str::to_owned), listener, prepared));
        }
        for (site, listener, prepared) in prepared_sites {
            let name = site.map_or_else(|| "Hosting".to_owned(), |site| format!("Hosting[{site}]"));
            servers.spawn(async move {
                (
                    "Hosting",
                    format!(
                        "{name}: {:?}",
                        crate::hosting::serve(listener, prepared).await
                    ),
                )
            });
        }
    }
    let functions_http_admission = fireemu_adapter_functions::http::HttpAdmission::new();
    let functions_http_profile = match cfg.profile {
        crate::config::CompatibilityProfile::Emulator => {
            fireemu_adapter_functions::http::FunctionsHttpProfile::Emulator
        }
        crate::config::CompatibilityProfile::Strict => {
            fireemu_adapter_functions::http::FunctionsHttpProfile::Strict
        }
    };
    if let (Some(listener), Some(runtime)) = (functions_listener, functions_runtime.clone()) {
        spawn_server!(
            "Functions",
            fireemu_adapter_functions::http::serve_functions_with_profile(
                listener,
                runtime,
                functions_http_admission.clone(),
                functions_http_profile,
            )
        );
    }
    if let (Some(listener), Some(runtime)) = (eventarc_listener, functions_runtime.clone()) {
        let project_number = cfg.auth_project_numbers.get(runtime.project()).copied();
        spawn_server!(
            "Eventarc",
            fireemu_adapter_functions::http::serve_eventarc_with_context(
                listener,
                runtime,
                functions_http_admission.clone(),
                functions_http_profile,
                Arc::new(fireemu_adapter_functions::eventarc_channels::ChannelStore::default()),
                fireemu_adapter_functions::eventarc_strict::EventarcContext {
                    project_number,
                    oauth_credentials: cfg.eventarc_oauth_credentials.clone().map(Arc::new),
                    authentication: cfg.eventarc_authentication,
                },
            )
        );
    }
    if let (Some(listener), Some(runtime)) = (tasks_listener, functions_runtime.clone()) {
        spawn_server!(
            "Cloud Tasks",
            fireemu_adapter_functions::http::serve_tasks(
                listener,
                runtime,
                functions_http_admission,
            )
        );
    }
    if let Some(listener) = pubsub_listener {
        spawn_server!(
            "Pub/Sub",
            fireemu_adapter_pubsub::serve_pubsub(listener, pubsub.clone())
        );
    }
    if let Some(listener) = database_listener {
        // Server values and the handshake read the daemon's virtual clock.
        let database_clock = clock.clone();
        spawn_server!(
            "Realtime Database",
            fireemu_adapter_database::server::serve(
                listener,
                realtime_database.clone(),
                fireemu_adapter_database::server::ServerConfig {
                    admission: Some(backend.barrier()),
                    clock: Arc::new(move || clock_millis(&database_clock)),
                    ..fireemu_adapter_database::server::ServerConfig::default()
                },
            )
        );
    }
    for (name, addr) in [
        ("firestore", addrs.firestore),
        ("auth", addrs.auth),
        ("storage", addrs.storage),
        ("functions", addrs.functions),
        ("eventarc", addrs.eventarc),
        ("tasks", addrs.tasks),
        ("pubsub", addrs.pubsub),
        ("database", addrs.database),
    ] {
        if let Some(addr) = addr {
            log_bus.publish(
                &fireemu_adapter_logging::LogInput::plain(
                    "info",
                    format!("{name} emulator started on {addr}"),
                    clock_millis(&clock),
                )
                .for_emulator(name),
            );
        }
    }
    let functions_log_pump = functions_runtime.clone().map(|runtime| {
        let bus = log_bus.clone();
        let clock = clock.clone();
        tokio::spawn(async move {
            type RunnerCursor = (Arc<fireemu_adapter_functions::runner::Runner>, Option<u64>);
            let mut cursors = std::collections::BTreeMap::<String, (RunnerCursor, bool)>::new();
            let mut poll = tokio::time::interval(std::time::Duration::from_millis(250));
            loop {
                poll.tick().await;
                for unit in runtime.current_runner_units() {
                    let ((runner, cursor), seen) = cursors
                        .entry(unit.key())
                        .or_insert_with(|| ((Arc::clone(&unit.runner), None), false));
                    if !Arc::ptr_eq(runner, &unit.runner) {
                        *runner = Arc::clone(&unit.runner);
                        *cursor = None;
                    }
                    *seen = true;
                    let slice = runner.logs_since(*cursor);
                    *cursor = Some(slice.next_seq);
                    if slice.truncated {
                        let codebase = unit.key();
                        bus.publish(
                            &fireemu_adapter_logging::LogInput::plain(
                                "warning",
                                format!(
                                    "earlier function logs were truncated for codebase {codebase}"
                                ),
                                clock_millis(&clock),
                            )
                            .for_emulator("functions"),
                        );
                    }
                    for line in slice.lines {
                        bus.publish(&function_log_input(
                            line.level(),
                            line.message(),
                            line.function(),
                            line.is_user(),
                            line.fields().clone(),
                            clock_millis(&clock),
                        ));
                    }
                }
                crate::functions::retain_current_cursors(&mut cursors);
            }
        })
    });
    if let Some(listener) = logging_listener {
        spawn_server!(
            "Logging emulator",
            fireemu_adapter_logging::serve_logging(listener, log_bus.clone())
        );
    }
    if let (Some(listener), Some(addr)) = (ui_listener, addrs.ui) {
        let state = ui::state(ui::Parts {
            database: addrs.database.map(|address| {
                let mut instances = cfg
                    .database_rules_resolved
                    .iter()
                    .map(|(instance, _)| instance.clone())
                    .collect::<std::collections::BTreeSet<_>>();
                instances.insert(format!("{}-default-rtdb", cfg.auth_project));
                fireemu_adapter_ui::database::DatabaseEndpoint {
                    address,
                    project: cfg.auth_project.clone(),
                    configured_instances: instances
                        .into_iter()
                        .map(|instance| {
                            let project = crate::database_rules::project_of_instance(
                                &instance,
                                &cfg.auth_project,
                            )
                            .to_owned();
                            (instance, project)
                        })
                        .collect(),
                }
            }),
            pubsub: addrs
                .pubsub
                .map(|address| fireemu_adapter_ui::pubsub::PubSubEndpoint {
                    address,
                    bearer_token: cfg.pubsub_local_bearer_token.clone(),
                }),
            remote_config: Some(remote_config.clone()),
            cfg: &cfg,
            only: &only,
            control_token: control_token.clone(),
            rest: rest.clone(),
            backend: backend.clone(),
            auth: auth.clone(),
            storage: storage.clone(),
            control: control.clone(),
            functions: functions_runtime.clone(),
            hosting: hosting_info,
            app_check,
            addrs: (
                addrs.firestore,
                addrs.control,
                addrs.storage,
                addrs.functions,
                addr,
            ),
        });
        spawn_server!("UI", fireemu_adapter_ui::server::serve_ui(listener, state));
    }
    let environment = child_environment(
        &cfg,
        &only,
        &addrs,
        &control_token,
        &storage_admin_capability,
    );
    let hosting_sites = cfg
        .hosting
        .as_ref()
        .into_iter()
        .flatten()
        .zip(addrs.hosting_sites.iter())
        .map(|(site, addr)| serde_json::json!({"site":site.site(),"url":format!("http://{addr}/")}))
        .collect::<Vec<_>>();
    let descriptor = serde_json::json!({"schemaVersion":1,"pid":std::process::id(),"projectId":cfg.auth_project,
        "hostingUrl":addrs.hosting.map(|addr| format!("http://{addr}/")),
        "hostingSites":hosting_sites,
        "uiUrl":addrs.ui.map(|addr| format!("http://{addr}/ui/")),
        "controlUrl":format!("http://{}",addrs.control),"controlToken":control_token,
        "environment":environment.iter().cloned().collect::<std::collections::BTreeMap<_,_>>()});
    let publication = ready_file
        .as_deref()
        .map(|path| super::readiness::ReadyFile::publish(path, &descriptor))
        .transpose();
    let (ready_guard, mut publication_error) = match publication {
        Ok(guard) => (guard, None),
        Err(error) => (None, Some(error)),
    };
    if publication_error.is_none()
        && seed_ready_file
            .as_deref()
            .is_some_and(std::path::Path::exists)
    {
        publication_error = Some(
            "seed ready file already exists or aliases --ready-file; refusing to run seed"
                .to_owned(),
        );
    }
    let mut seed_ready_guard = None;
    let mut owner_closed = Box::pin(super::owner_input_closed(owner_stdin));
    // A stop requested while the daemon was still starting: neither the seed nor the command
    // runs, and the shutdown below follows as for a stop right after the start.
    let mut stopped_while_starting = stops.pending();
    if publication_error.is_none() && stopped_while_starting.is_none() {
        if let Some(seed_cmd) = &seed_command {
            if !quiet {
                outln!("  running seed command: {seed_cmd}");
            }
            // Looked at again right before the spawn: the line above can wait for the terminal.
            stopped_while_starting = stops.pending();
        }
    }
    if publication_error.is_none() && stopped_while_starting.is_none() {
        if let Some(seed_cmd) = &seed_command {
            let seed_plan = super::ExecPlan {
                command: super::ExecCommand::Shell(seed_cmd.clone()),
            };
            match spawn_child(&seed_plan, &environment) {
                Err(error) => {
                    publication_error = Some(format!("cannot start seed command: {error}"));
                }
                Ok(mut seed_child) => {
                    let seed_pid = super::child_id(&seed_child);
                    stops.set_command(seed_pid);
                    tokio::select! {
                        () = &mut owner_closed => {
                            if let Some(pid) = seed_pid {
                                let _ = super::stop_child(&mut seed_child, pid, "-TERM").await;
                            }
                            publication_error = Some("seed interrupted: owner stdin closed".to_owned());
                        }
                        signal = stops.recv() => {
                            if let Some(pid) = seed_pid {
                                let _ = super::stop_child(&mut seed_child, pid, signal.child_signal()).await;
                            }
                            publication_error = Some(match signal {
                                StopSignal::Interrupt => "seed interrupted by signal".to_owned(),
                                other => format!("seed interrupted by {}", other.name()),
                            });
                        }
                        result = servers.join_next() => {
                            if let Some(pid) = seed_pid {
                                let _ = super::stop_child(&mut seed_child, pid, "-TERM").await;
                            }
                            publication_error = Some(match result {
                                Some(Ok((name, result))) => format!("{name} server stopped: {result}"),
                                Some(Err(error)) => format!("server task stopped: {error}"),
                                None => "all server tasks stopped".to_owned(),
                            });
                        }
                        status = wait_child(Some(&mut seed_child)) => {
                            if let Some(pid) = seed_pid {
                                #[cfg(not(windows))]
                                super::sweep_child_tree(&mut seed_child, pid);
                                #[cfg(windows)]
                                super::sweep_child_tree(&mut seed_child, pid).await;
                            }
                            // Reaped: a forced exit must not signal its (reusable) pid.
                            stops.set_command(None);
                            match status {
                                Ok(status) if status.success() => {
                                    if !quiet {
                                        outln!("  seed command completed");
                                    }
                                    if let Some(path) = seed_ready_file.as_deref() {
                                        let mut seed_descriptor = descriptor.clone();
                                        if let Some(obj) = seed_descriptor.as_object_mut() {
                                            obj.insert(
                                                "seed".to_owned(),
                                                serde_json::json!({"status": "completed"}),
                                            );
                                        }
                                        match super::readiness::ReadyFile::publish(path, &seed_descriptor) {
                                            Ok(guard) => seed_ready_guard = Some(guard),
                                            Err(error) => publication_error = Some(error),
                                        }
                                    }
                                }
                                Ok(status) => {
                                    publication_error = Some(format!(
                                        "seed command exited with status {}",
                                        exit_code(status)
                                    ));
                                }
                                Err(error) => {
                                    publication_error = Some(format!("waiting for seed command: {error}"));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    // The seed command was reaped (or stopped) above; a forced exit has no command to kill now.
    stops.set_command(None);
    // Every listener is now served, so an exec child can safely use all advertised endpoints.
    // A stop that came while the seed command was finishing starts no command and prints no
    // line for one. It is looked at again right before the spawn: the line can wait for the
    // terminal.
    if stopped_while_starting.is_none() {
        stopped_while_starting = stops.pending();
    }
    if !quiet && exec.is_some() && publication_error.is_none() && stopped_while_starting.is_none() {
        outln!("  running command");
        stopped_while_starting = stops.pending();
    }
    let mut child = if publication_error.is_none() && stopped_while_starting.is_none() {
        match &exec {
            Some(plan) => {
                let env = child_environment(
                    &cfg,
                    &only,
                    &addrs,
                    &control_token,
                    &storage_admin_capability,
                );
                Some(spawn_child(plan, &env)?)
            }
            None => None,
        }
    } else {
        None
    };
    let child_pid = child.as_ref().and_then(super::child_id);
    stops.set_command(child_pid);
    let mut stopped_by = stopped_while_starting;
    let outcome = if let Some(error) = publication_error {
        Err(error)
    } else if stopped_while_starting.is_some() {
        Ok(None)
    } else {
        tokio::select! {
            () = &mut owner_closed => Ok(None),
            result = servers.join_next() => match result {
                Some(Ok((name, result))) => Err(format!("{name} server stopped: {result}")),
                Some(Err(error)) => Err(format!("server task stopped: {error}")),
                None => Err("all server tasks stopped".to_owned()),
            },
            status = wait_child(child.as_mut()) => match status {
                Ok(status) => Ok(Some(exit_code(status))),
                Err(e) => Err(format!("waiting for the command: {e}")),
            },
            signal = stops.recv() => {
                stopped_by = Some(signal);
                Ok::<Option<i32>, String>(None)
            }
        }
    };
    drop(seed_ready_guard);
    drop(ready_guard);
    // Keep services and the Hub locator alive through child cleanup, export, and Functions
    // shutdown. Every remaining server is then aborted and joined before its listener can leave
    // this function.
    if let Some(pump) = &functions_log_pump {
        pump.abort();
    }
    let mut code = match (&outcome, child.as_mut(), child_pid) {
        (Ok(Some(code)), Some(child), Some(pid)) => {
            #[cfg(not(windows))]
            super::sweep_child_tree(child, pid);
            #[cfg(windows)]
            super::sweep_child_tree(child, pid).await;
            *code
        }
        (Ok(Some(code)), _, None) => *code,
        (_, Some(child), Some(pid)) => {
            let signal = stopped_by.map_or("-INT", StopSignal::child_signal);
            stop_child(child, pid, signal).await
        }
        _ => 0,
    };
    // The command was reaped: a forced exit from here on must not signal its (reusable) pid.
    stops.set_command(None);
    if let Some(output) = &write_missing_indexes {
        let path = &output.path;
        let reports = fireemu_adapter_grpc::gateway::missing_index_reports();
        let dropped = fireemu_adapter_grpc::gateway::missing_index_dropped(None);
        if dropped > 0 {
            errln!(
                "warning: {dropped} missing Firestore index report(s) were dropped because the per-run report limit was exceeded"
            );
        }
        let distinct_databases: std::collections::BTreeSet<&str> =
            reports.iter().map(|r| r.database.as_str()).collect();
        if !missing_indexes_output_matches(&distinct_databases, output.explicit) {
            errln!(
                "error: --write-missing-indexes cannot merge missing indexes from database(s) ({}) into {}; pass an explicit per-database file path via --write-missing-indexes=<file>",
                distinct_databases.into_iter().collect::<Vec<_>>().join(", "),
                path.display()
            );
            code = export_failure_exit_code(code);
        } else if !reports.is_empty() {
            match merge_missing_indexes_file(path, &reports) {
                Ok(added) => {
                    if !quiet && added > 0 {
                        outln!(
                            "wrote {added} missing Firestore index(es) to {}",
                            path.display()
                        );
                    }
                }
                Err(e) => {
                    errln!(
                        "error: writing missing Firestore indexes to {} failed: {e}",
                        path.display()
                    );
                    code = export_failure_exit_code(code);
                }
            }
        }
    }
    if let Some(dir) = &export_on_exit {
        use hub::ExportRunner as _;
        match exporter.export(dir, "exit") {
            Ok(report) => {
                if !quiet {
                    for warning in &report.warnings {
                        errln!("warning: {warning}");
                    }
                    outln!("exported to {}", dir.display());
                }
            }
            // The official CLI's `exportOnExit` catches the failure, logs "Automatic export
            // to ... failed, going to exit now" as a warning and leaves the script's exit code
            // alone, so a CI job that depends on the export passes without it. fireemu reports
            // it as an error instead (owner decision 2026-10-13): a command that failed keeps
            // its own status, and any other run exits 1.
            Err(e) => {
                errln!(
                    "error: automatic export to {} failed, going to exit now: {e}",
                    dir.display()
                );
                code = export_failure_exit_code(code);
            }
        }
    }
    if let Some(runtime) = functions_runtime {
        // Close Functions source admission only after every Firestore and Storage mutation
        // already admitted through the shared session barrier has published its reservation.
        // New source requests can enter after this short critical section, but their runtime
        // reservation fails before the source state changes.
        close_functions_source_admission(&backend.barrier(), || runtime.begin_shutdown());
        bounded_stage(
            "the Functions runtime",
            FUNCTIONS_STAGE_BOUND,
            runtime.shutdown(),
        )
        .await;
    }
    bounded_stage(
        "the Pub/Sub push dispatcher",
        STAGE_BOUND,
        pubsub.shutdown_push_dispatcher(),
    )
    .await;
    servers.abort_all();
    bounded_stage("the servers", STAGE_BOUND, async {
        while servers.join_next().await.is_some() {}
    })
    .await;
    // The spill directory goes with the daemon's own handles, not with a destructor that may
    // never run; the managed-storage bridge still holds the state.
    release_storage_spill(&storage);
    // Discovery is retired as an explicit, ordered step of shutdown, while the runtime is
    // still up and every server that answered on the advertised origin has stopped. Dropping
    // the locator on the way out is kept as a fallback, not as the mechanism: a destructor
    // cannot be relied on to run at all.
    if let Some(note) = locator.and_then(hub::Locator::release) {
        errln!("warning: {note}");
    }
    // The denial lines queued so far are written before the exit. A request still running in a
    // detached connection task when the listeners stop can queue a line after this flush, and
    // that line may be lost at exit: an accepted loss, bounded to the requests in flight then.
    if let Some(flush) = &denial_flush {
        flush();
    }
    outcome.map(|_| code)
}

fn missing_indexes_output_matches(
    databases: &std::collections::BTreeSet<&str>,
    explicit: bool,
) -> bool {
    databases.len() <= 1
        && (explicit
            || databases
                .iter()
                .all(|db| db.ends_with("/databases/(default)")))
}

/// Merges discovered missing Firestore composite indexes into `path` (`firestore.indexes.json`),
/// preserving existing `indexes` and `fieldOverrides`, deduplicating entries, and writing
/// atomically via a temporary file in the same directory. Returns the number of newly added
/// indexes.
fn merge_missing_indexes_file(
    path: &std::path::Path,
    reports: &[fireemu_adapter_grpc::gateway::MissingIndexReport],
) -> Result<usize, String> {
    let mut root: serde_json::Map<String, serde_json::Value> = if path.exists() {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let parsed: serde_json::Value = serde_json::from_str(&raw)
            .map_err(|e| format!("invalid JSON in {}: {e}", path.display()))?;
        parsed
            .as_object()
            .cloned()
            .ok_or_else(|| format!("{} must contain a JSON object", path.display()))?
    } else {
        let mut obj = serde_json::Map::new();
        obj.insert("indexes".to_owned(), serde_json::Value::Array(Vec::new()));
        obj.insert(
            "fieldOverrides".to_owned(),
            serde_json::Value::Array(Vec::new()),
        );
        obj
    };

    let mut composite_fragments = Vec::new();
    let mut override_fragments = Vec::new();
    for report in reports {
        let parsed: serde_json::Value = serde_json::from_str(&report.fragment)
            .map_err(|e| format!("invalid missing-index fragment: {e}"))?;
        if parsed.get("fieldPath").is_some() {
            override_fragments.push(parsed);
        } else {
            composite_fragments.push(parsed);
        }
    }

    let mut added = 0usize;
    {
        let indexes = root
            .entry("indexes".to_owned())
            .or_insert_with(|| serde_json::Value::Array(Vec::new()))
            .as_array_mut()
            .ok_or_else(|| format!("{}: \"indexes\" must be a JSON array", path.display()))?;

        let mut seen: std::collections::BTreeSet<String> = indexes
            .iter()
            .filter_map(|v| serde_json::to_string(v).ok())
            .collect();

        for parsed in composite_fragments {
            if let Ok(key) = serde_json::to_string(&parsed) {
                if seen.insert(key) {
                    indexes.push(parsed);
                    added += 1;
                }
            }
        }
    }

    {
        let overrides = root
            .entry("fieldOverrides".to_owned())
            .or_insert_with(|| serde_json::Value::Array(Vec::new()))
            .as_array_mut()
            .ok_or_else(|| {
                format!(
                    "{}: \"fieldOverrides\" must be a JSON array",
                    path.display()
                )
            })?;

        for parsed in override_fragments {
            let cg = parsed.get("collectionGroup").and_then(|v| v.as_str());
            let fp = parsed.get("fieldPath").and_then(|v| v.as_str());
            let new_entries = parsed
                .get("indexes")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            if let (Some(cg), Some(fp)) = (cg, fp) {
                if let Some(existing) = overrides.iter_mut().find(|entry| {
                    entry.get("collectionGroup").and_then(|v| v.as_str()) == Some(cg)
                        && entry.get("fieldPath").and_then(|v| v.as_str()) == Some(fp)
                }) {
                    if let Some(existing_indexes) =
                        existing.get_mut("indexes").and_then(|v| v.as_array_mut())
                    {
                        let mut seen_modes: std::collections::BTreeSet<String> = existing_indexes
                            .iter()
                            .filter_map(|v| serde_json::to_string(v).ok())
                            .collect();
                        for mode in new_entries {
                            if let Ok(key) = serde_json::to_string(&mode) {
                                if seen_modes.insert(key) {
                                    existing_indexes.push(mode);
                                    added += 1;
                                }
                            }
                        }
                    }
                    continue;
                }
            }
            overrides.push(parsed);
            added += 1;
        }
    }

    if added == 0 && path.exists() {
        return Ok(0);
    }

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create directory {}: {e}", parent.display()))?;
        }
    }
    let formatted = format_indexes_document(&root)?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("firestore.indexes.json");
    let tmp_path = path.with_file_name(format!(".{file_name}.{}.tmp", std::process::id()));
    std::fs::write(&tmp_path, formatted)
        .map_err(|e| format!("cannot write {}: {e}", tmp_path.display()))?;
    std::fs::rename(&tmp_path, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        format!("cannot replace {}: {e}", path.display())
    })?;
    Ok(added)
}

/// Formats a `firestore.indexes.json` object using the Firebase CLI canonical key order:
/// top-level `"indexes"` before `"fieldOverrides"` (then any extra keys), and within each
/// composite index entry `"collectionGroup"`, `"queryScope"`, `"fields"` (then any extra keys).
fn format_indexes_document(
    root: &serde_json::Map<String, serde_json::Value>,
) -> Result<String, String> {
    fn push_indent(out: &mut String, depth: usize) {
        for _ in 0..depth {
            out.push_str("  ");
        }
    }

    fn write_pretty_value(
        out: &mut String,
        val: &serde_json::Value,
        depth: usize,
        key_order: &[&str],
    ) -> Result<(), String> {
        match val {
            serde_json::Value::Object(map) => {
                if map.is_empty() {
                    out.push_str("{}");
                    return Ok(());
                }
                out.push_str("{\n");
                let mut ordered_keys: Vec<&String> = Vec::with_capacity(map.len());
                for preferred in key_order {
                    if let Some((k, _)) = map.get_key_value(*preferred) {
                        ordered_keys.push(k);
                    }
                }
                for k in map.keys() {
                    if !key_order.contains(&k.as_str()) {
                        ordered_keys.push(k);
                    }
                }
                for (idx, k) in ordered_keys.iter().enumerate() {
                    push_indent(out, depth + 1);
                    let encoded_key = serde_json::to_string(k)
                        .map_err(|e| format!("cannot serialize index key: {e}"))?;
                    out.push_str(&encoded_key);
                    out.push_str(": ");
                    let child = &map[*k];
                    let child_order: &[&str] = if depth == 0 && k.as_str() == "indexes" {
                        &["collectionGroup", "queryScope", "fields"]
                    } else if k.as_str() == "fields" {
                        &["fieldPath", "order", "arrayConfig", "vectorConfig"]
                    } else {
                        &[]
                    };
                    if let serde_json::Value::Array(items) = child {
                        write_pretty_array(out, items, depth + 1, child_order)?;
                    } else {
                        write_pretty_value(out, child, depth + 1, child_order)?;
                    }
                    if idx + 1 < ordered_keys.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                push_indent(out, depth);
                out.push('}');
                Ok(())
            }
            serde_json::Value::Array(items) => write_pretty_array(out, items, depth, key_order),
            other => {
                let s = serde_json::to_string(other)
                    .map_err(|e| format!("cannot serialize indexes JSON: {e}"))?;
                out.push_str(&s);
                Ok(())
            }
        }
    }

    fn write_pretty_array(
        out: &mut String,
        items: &[serde_json::Value],
        depth: usize,
        item_key_order: &[&str],
    ) -> Result<(), String> {
        if items.is_empty() {
            out.push_str("[]");
            return Ok(());
        }
        out.push_str("[\n");
        for (idx, item) in items.iter().enumerate() {
            push_indent(out, depth + 1);
            write_pretty_value(out, item, depth + 1, item_key_order)?;
            if idx + 1 < items.len() {
                out.push(',');
            }
            out.push('\n');
        }
        push_indent(out, depth);
        out.push(']');
        Ok(())
    }

    let mut out = String::new();
    write_pretty_value(
        &mut out,
        &serde_json::Value::Object(root.clone()),
        0,
        &["indexes", "fieldOverrides"],
    )?;
    out.push('\n');
    Ok(out)
}

/// The exit status of a run whose `--export-on-exit` failed: a command's own failure is kept,
/// and a status that reported success becomes 1.
const fn export_failure_exit_code(code: i32) -> i32 {
    if code == 0 {
        1
    } else {
        code
    }
}

fn close_functions_source_admission(
    barrier: &fireemu_core_session::barrier::AdmissionBarrier,
    close: impl FnOnce(),
) {
    let _exclusive = barrier.exclusive();
    close();
}

/// The stack of every runtime thread (see `build_runtime`).
const RUNTIME_THREAD_STACK_BYTES: usize = 8 * 1024 * 1024;

fn build_runtime() -> Result<tokio::runtime::Runtime, String> {
    let worker_override = std::env::var("FIREEMU_WORKER_THREADS").ok();
    let blocking_override = std::env::var("FIREEMU_MAX_BLOCKING_THREADS").ok();
    let available = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    let (workers, blocking) = runtime_thread_counts(
        available,
        worker_override.as_deref(),
        blocking_override.as_deref(),
    )?;
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .max_blocking_threads(blocking)
        // Security Rules evaluate expressions as deep as production compiles them (up to the
        // evaluator's own bound), which a debug build's frames do not fit into tokio's
        // default 2 MiB.
        .thread_stack_size(RUNTIME_THREAD_STACK_BYTES)
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start runtime: {e}"))
}

/// A wall-clock reading in nanoseconds since the Unix epoch.
fn wall_nanos_of(time: std::time::SystemTime) -> i128 {
    time.duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i128::try_from(elapsed.as_nanos()).ok())
        .unwrap_or(0)
}

/// The daemon's clock: it follows real time unless `daemon.clock` freezes it, and a ticker then
/// tells its observers (schedules, waiting tasks) that time has passed. `reading` is the wall
/// clock's reading at which an unpinned start was taken; a pinned start begins to run now.
/// Must be called inside the runtime.
fn make_clock(cfg: &RuntimeConfig, reading: Option<i128>) -> Arc<Mutex<VirtualClock>> {
    // Real time is the wall clock's, so a clock that has run for days still agrees with the
    // callers' clocks. A frozen clock keeps the source too, so `clock:resume` can let it run.
    let source: fireemu_core_session::clock::TimeSource =
        Arc::new(|| wall_nanos_of(std::time::SystemTime::now()));
    // The source reads the wall clock in nanoseconds since the Unix epoch: that reading is the
    // wall instant.
    let wall: fireemu_core_session::clock::WallSource =
        Arc::new(fireemu_core_types::time::LogicalInstant::from_nanos);
    let clock = if cfg.clock_frozen() {
        VirtualClock::new(cfg.clock_start).with_time_source(source)
    } else {
        VirtualClock::following_with(
            cfg.clock_start,
            source,
            reading.unwrap_or_else(|| wall_nanos_of(std::time::SystemTime::now())),
        )
    };
    let clock = Arc::new(Mutex::new(clock.with_wall_clock(wall)));
    // The ticker runs in both modes: a frozen clock publishes nothing until it resumes.
    tokio::spawn(clock_ticker(Arc::downgrade(&clock)));
    clock
}

/// How long shutdown gives each stage that waits on other tasks: the Functions runtime (which
/// lets its running invocations finish), the Pub/Sub push dispatcher and the servers it aborts.
const FUNCTIONS_STAGE_BOUND: std::time::Duration = std::time::Duration::from_secs(5);
const STAGE_BOUND: std::time::Duration = std::time::Duration::from_secs(1);

/// Runs one shutdown stage for at most `bound`, saying so when it does not finish.
async fn bounded_stage<T>(
    stage: &str,
    bound: std::time::Duration,
    work: impl std::future::Future<Output = T>,
) -> Option<T> {
    if let Ok(done) = tokio::time::timeout(bound, work).await {
        Some(done)
    } else {
        errln!(
            "warning: shutdown: {stage} did not finish within {} ms; going on without it",
            bound.as_millis()
        );
        None
    }
}

/// Stops the runtime once the daemon has stopped. Dropping it waits for the blocking tasks that
/// are still running, which is what lets an export (an admin Hub export, a Functions snapshot
/// copy) that began before the signal finish writing instead of being cut off mid-file.
fn stop_runtime(runtime: tokio::runtime::Runtime) {
    drop(runtime);
}

/// How often a clock that follows real time publishes its running time to its observers.
const CLOCK_TICK: std::time::Duration = std::time::Duration::from_millis(100);

/// Publishes the running time of a clock that follows real time until the clock is gone.
async fn clock_ticker(clock: std::sync::Weak<Mutex<VirtualClock>>) {
    let mut interval = tokio::time::interval(CLOCK_TICK);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        interval.tick().await;
        let Some(shared) = clock.upgrade() else {
            return;
        };
        let _ = shared.lock().map(|mut running| running.sync());
    }
}

struct PreparedAuthRules {
    barrier: Arc<fireemu_core_session::barrier::AdmissionBarrier>,
    registry: Arc<fireemu_core_auth::store::AuthRegistry>,
    rules: Arc<RulesetSlot>,
    database_rules: std::collections::BTreeMap<String, Arc<RulesetSlot>>,
    storage_rules: super::LoadedStorageRules,
}

async fn prepare_auth_rules_while_app_check_key_generates<K: Send + 'static, P>(
    task: Option<tokio::task::JoinHandle<Result<K, String>>>,
    prepare: impl FnOnce() -> Result<P, String>,
) -> Result<(P, Option<K>), String> {
    let prepared = prepare();
    let key = match task {
        Some(task) => Some(
            task.await
                .map_err(|error| format!("App Check RSA key: {error}"))??,
        ),
        None => None,
    };
    Ok((prepared?, key))
}

fn prepare_auth_rules(
    cfg: &RuntimeConfig,
    starts: &crate::plan::ServiceStarts,
    backend: &Arc<LocalBackend>,
    auth_store: &Arc<Mutex<AuthStore>>,
) -> Result<PreparedAuthRules, String> {
    let barrier = backend.barrier();
    let registry = Arc::new(
        fireemu_core_auth::store::AuthRegistry::with_project_numbers_and_lifecycle_incarnation(
            &cfg.auth_project,
            auth_store.clone(),
            cfg.auth_project_numbers.clone(),
            crate::random_u128()?,
        ),
    );
    // A project created after start receives declared seeds before namespace overrides.
    auth_startup::initialize_registry(cfg, &registry)?;
    let mut compilations = RulesCompilationCache::default();
    let rules_literals = cfg.profile.lone_surrogates();
    let rules = Arc::new(
        RulesetSlot::new(if starts.firestore {
            load_rules(cfg, &mut compilations)?
        } else {
            LoadedRules::default()
        })
        .with_lone_surrogates(rules_literals),
    );
    let mut database_rules = std::collections::BTreeMap::new();
    if starts.firestore {
        for (database, files) in &cfg.firestore_databases {
            if database == fireemu_core_types::ids::DatabaseId::DEFAULT {
                continue;
            }
            let loaded = match &files.rules {
                Some(path) => {
                    let source = std::fs::read_to_string(path)
                        .map_err(|error| format!("rules source {path}: {error}"))?;
                    compilations
                        .load(&source)
                        .map_err(|error| format!("rules source {path} does not parse: {error}"))?
                }
                None => LoadedRules::default(),
            };
            database_rules.insert(
                database.clone(),
                Arc::new(RulesetSlot::new(loaded).with_lone_surrogates(rules_literals)),
            );
        }
    }
    let storage_rules = if starts.storage {
        load_storage_rules(cfg, &mut compilations)?
    } else {
        crate::LoadedStorageRules {
            registry: Arc::new(fireemu_adapter_http::storage::StorageRulesRegistry::default()),
            watched: Vec::new(),
        }
    };
    drop(compilations);
    Ok(PreparedAuthRules {
        barrier,
        registry,
        rules,
        database_rules,
        storage_rules,
    })
}

pub(super) fn run(options: Options, exec: Option<ExecPlan>) -> ExitCode {
    let Options {
        mut cfg,
        only,
        verbosity,
        import,
        export_on_exit,
        write_missing_indexes,
        ready_file,
        seed_command,
        seed_ready_file,
        owner_stdin,
        config_origin,
        inherited_env,
        ..
    } = options;
    let quiet = verbosity == Verbosity::Quiet;
    fireemu_adapter_support::term::set_debug_enabled(verbosity == Verbosity::Debug);
    fireemu_adapter_support::term::set_quiet_enabled(quiet);
    // The wall-clock reading an unpinned clock start was taken at, so that a clock that follows
    // real time does not lag by the time the daemon takes to build its runtime. A pinned start
    // begins to run when the clock is made.
    let mut clock_reading = None;
    if !cfg.clock_start_pinned {
        // Unpinned: start at the precise wall-clock instant so a credential mutation around
        // a second boundary cannot lag the caller by the subsecond part discarded at startup.
        // Token claims are still serialized at second precision; daemon.clockStart pins the
        // logical clock for reproducible runs.
        let wall_start = std::time::SystemTime::now();
        cfg.clock_start = logical_system_time(wall_start);
        clock_reading = Some(wall_nanos_of(wall_start));
    }
    let runtime = match build_runtime() {
        Ok(r) => r,
        Err(e) => {
            errln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(async move {
        // The stop signals are installed before anything else: everything below this line
        // can advertise readiness, and a SIGTERM that arrives before its handler exists
        // terminates the process without running a destructor.
        // They are watched from here on, too: a stop request during a long start (an import,
        // the Functions start) is announced at once, and a second one ends the process.
        let stops = ShutdownSignals::install().watch(quiet);
        let clock = make_clock(&cfg, clock_reading);
        let created_at = cfg.database_create_time.unwrap_or(cfg.clock_start);
        if created_at > cfg.clock_start {
            return Err(format!(
                "firestore.databaseCreateTime {} is after the clock start {}",
                created_at.to_rfc3339().unwrap_or_default(),
                cfg.clock_start.to_rfc3339().unwrap_or_default()
            ));
        }
        // A database `firebase.json` declares must have an id production could create, which
        // only `databases.create` checked until now. The official emulator takes any name, so the
        // `emulator` profile does not.
        if cfg.profile == crate::config::CompatibilityProfile::Strict {
            for database in cfg.firestore_databases.keys() {
                if !fireemu_adapter_grpc::admin::rest::valid_database_id(database) {
                    return Err(format!(
                        "firebase.json: the Firestore database {database:?} cannot exist in production: {}",
                        fireemu_adapter_grpc::admin::rest::DATABASE_ID_RULE
                    ));
                }
            }
        }
        let starts = crate::plan::ServiceStarts::resolve(&cfg, &only)?;
        // The index file declares the query-planning indexes and the TTL policies together.
        // Focused CI shards that exclude Firestore (e.g. --only auth or --only storage) skip
        // loading Firestore indexes and text index definitions.
        let (default_indexes, default_ttl_policies) = if starts.firestore {
            match &cfg.index_file {
                Some(path) => control::load_index_file(path, cfg.index_file_checks())?,
                None => Default::default(),
            }
        } else {
            Default::default()
        };
        let gateway = Gateway {
            enforce_limits: cfg.enforce_limits,
            ctx: PlanningContext {
                edition: cfg.edition,
                api_mode: cfg.api_mode,
                policy: cfg.index_policy(),
            },
            indexes: default_indexes,
        };
        let (contention_wait, virtual_contention) = contention_for(cfg.profile);
        let backend = if cfg.clock_start_pinned {
            LocalBackend::new(gateway.clone(), clock.clone(), cfg.seed)
                .with_contention_wait(contention_wait)
        } else {
            LocalBackend::new(gateway.clone(), clock.clone(), cfg.seed)
                .with_contention_wait(contention_wait)
                .with_unlimited_history()
        };
        let backend = if virtual_contention {
            backend.with_virtual_contention_wait()
        } else {
            backend
        }
        // A database the configuration names exists before anything writes to it. Under the
        // strict profile every other named database is refused until a create path (an import
        // or a snapshot restore) materializes it.
        .with_declared_databases(cfg.firestore_databases.keys().cloned())
        .with_ttl_sweep_interval(cfg.ttl_sweep_interval)
        .with_created_at(created_at)
        .with_implicit_database_creation(cfg.implicit_database_creation);
        // `firestore.history` lowers local bounds production does not have. It comes after the
        // wall-clock switch, which lifts the per-path cap.
        let backend = match cfg.history_max_versions_per_path {
            Some(versions) => backend.with_history_version_limit(versions),
            None => backend,
        };
        let backend = match cfg.history_max_bytes {
            Some(max_bytes) => {
                backend.with_history_limits(fireemu_core_firestore::store::HistoryLimits {
                    max_bytes,
                    ..fireemu_core_firestore::store::HistoryLimits::default()
                })
            }
            None => backend,
        };
        // Scope decision C11: under the strict profile, projects.unknownProjects = "refuse"
        // makes the daemon's project the only one that exists.
        if let Some(seconds) = cfg.deleted_database_id_cooldown {
            backend.admin().set_deleted_id_cooldown(seconds);
        }
        let backend = Arc::new(
            if cfg.refuse_unknown_projects
                && cfg.profile == crate::config::CompatibilityProfile::Strict
            {
                backend.with_project_boundary(cfg.auth_project.clone())
            } else {
                backend
            },
        );
        backend.replace_shared_ttl_catalog(
            fireemu_core_types::ids::DatabaseId::DEFAULT,
            default_ttl_policies,
        );
        if starts.firestore {
            for (database, files) in &cfg.firestore_databases {
                if database != fireemu_core_types::ids::DatabaseId::DEFAULT {
                    if let Some(path) = &files.indexes {
                        let (indexes, ttl_policies) =
                            control::load_index_file(path, cfg.index_file_checks())?;
                        backend.replace_database_indexes(database, indexes);
                        backend.replace_shared_ttl_catalog(database, ttl_policies);
                    }
                }
            }
        }
        // Text Index definitions (FS-TEXT-VAL-1): validated at start when Firestore is enabled.
        let text_indexes = Arc::new(Mutex::new(if starts.firestore {
            control::load_text_indexes(&cfg)?
        } else {
            fireemu_core_firestore::text_index::TextIndexCatalog::default()
        }));
        backend.set_text_indexes(text_indexes.clone(), cfg.production_exact).map_err(|error| error.to_string())?;
        // The sessions' fault plans (spec 18), shared by every adapter; empty until PUT.
        let faults: fireemu_core_session::fault::SharedFaultRegistry =
            Arc::new(fireemu_core_session::fault::FaultRegistry::new());
        backend.set_faults(faults.clone());
        // Which session owns which project, bucket and API key.
        let mut default_tenancy = fireemu_core_session::tenancy::Tenancy::new(&cfg.auth_project);
        default_tenancy.declare_default_api_keys(&cfg.auth_api_keys);
        let tenancy: fireemu_core_session::tenancy::SharedTenancy =
            Arc::new(RwLock::new(default_tenancy));
        backend.set_tenancy(tenancy.clone());
        install_auth_credential_entropy()?;
        let auth_store = Arc::new(Mutex::new(AuthStore::new(
            &cfg.auth_project,
            SplitMix64::new(cfg.seed ^ 0xA0),
            cfg.auth_totp.unwrap_or_default(),
        )));
        if let Ok(mut store) = auth_store.lock() {
            auth_startup::initialize_initial_store(&cfg, &mut store)?;
        }
        if let (Some(warning), false) = (cfg.auth_totp_warning(), quiet) {
            errln!("warning: {warning}");
        }
        // Both keys are 2048-bit RSA and slow to generate in a debug build; when both are
        // wanted they are generated concurrently on blocking tasks. They are always separate
        // keys: the Auth key is derived from the session seed, the App Check key is drawn from
        // the operating system CSPRNG once per daemon instance (spec 7.2).
        let want_auth_key = only.uses_auth_identity()
            && cfg.id_token_signing == fireemu_core_auth::jwt::SigningMode::SessionRsa;
        let want_blocking_key = cfg.profile == crate::config::CompatibilityProfile::Strict
            && cfg.functions_auth_blocking_token == crate::config::AuthBlockingToken::Production
            && only.functions && only.auth;
        let want_app_check = only.app_check_available(&cfg.app_check);
        if (want_auth_key || want_blocking_key || (want_app_check && !cfg.app_check.implicit())) && !quiet {
            outln!("  generating the RSA signing keys ...");
        }
        let auth_key = want_auth_key.then(|| {
            let seed = cfg.seed ^ 0x2256;
            tokio::task::spawn_blocking(move || session_rsa_cache::load_or_generate(seed))
        });
        let blocking_key = want_blocking_key.then(|| {
            let seed = cfg.seed ^ 0xB10C;
            tokio::task::spawn_blocking(move || fireemu_adapter_http::signing::RsaSigner::from_seed(seed))
        });
        // The development default serves App Check without anyone asking for it, so its key is
        // generated when something first needs it; an App Check the configuration enables is
        // generated now, as before, so a run that relies on it starts with the key in hand.
        let app_check_implicit = cfg.app_check.implicit();
        let app_check_key = (want_app_check && !app_check_implicit).then(|| {
            tokio::task::spawn_blocking(|| {
                fireemu_adapter_http::signing::AppCheckRsaSigner::generate(
                    fireemu_adapter_http::signing::AppCheckKeySource::OperatingSystem,
                )
            })
        });
        let app_check_signer = match app_check_key.as_ref() {
            None if want_app_check => {
                let signer = fireemu_adapter_http::signing::AppCheckRsaSigner::lazy(
                    fireemu_adapter_http::signing::AppCheckKeySource::OperatingSystem,
                )?;
                // Generated in the background once the daemon is up, so a run that uses App
                // Check does not pay for the prime search on its first request, and a run that
                // never does only spends spare CPU. It runs on a thread of its own, not on the
                // runtime's blocking pool: nothing persists from it, and the runtime waits for
                // its pool on the way out, which would hold a stopping daemon for the whole
                // prime search (seconds in a debug build). The end of the process ends it.
                let warm = signer.clone();
                std::thread::Builder::new()
                    .name("fireemu-app-check-prewarm".to_owned())
                    .spawn(move || {
                        if let Err(error) = warm.prewarm() {
                            errln!(
                                "warning: the App Check key could not be generated: {error}"
                            );
                        }
                    })
                    .map_err(|e| format!("cannot start the App Check key generation: {e}"))?;
                Some(signer)
            }
            Some(_) | None => None,
        };
        let (prepared, explicit_app_check_signer) =
            prepare_auth_rules_while_app_check_key_generates(app_check_key, || {
                prepare_auth_rules(&cfg, &starts, &backend, &auth_store)
            })
            .await?;
        let app_check_signer = explicit_app_check_signer.or(app_check_signer);
        let PreparedAuthRules {
            barrier,
            registry,
            rules,
            database_rules,
            storage_rules,
        } = prepared;
        start_firestore_config_reload_supervisors(
            &cfg,
            &starts,
            &backend,
            &rules,
            &database_rules,
            &storage_rules,
            &barrier,
        );
        let Listeners {
            firestore: grpc_listener,
            control: http_listener,
            auth_selected,
            storage: storage_listener,
            functions: functions_listener,
        hosting: hosting_listener,
            eventarc: eventarc_listener,
            tasks: tasks_listener,
            pubsub: pubsub_listener,
            database: database_listener,
            hub: hub_listener,
            logging: logging_listener,
        } = bind_listeners(&cfg, &only).await?;
        let grpc_addr = match grpc_listener.as_ref() {
            Some(l) => Some(l.local_addr().map_err(|e| e.to_string())?),
            None => None,
        };
        let http_addr = http_listener.local_addr().map_err(|e| e.to_string())?;
        let storage_addr = match storage_listener.as_ref() {
            Some(l) => Some(l.local_addr().map_err(|e| e.to_string())?),
            None => None,
        };
        let functions_addr = functions_listener
            .as_ref()
            .and_then(|l| l.local_addr().ok());
        let eventarc_addr = eventarc_listener
            .as_ref()
            .and_then(|l| l.local_addr().ok());
        let tasks_addr = tasks_listener.as_ref().and_then(|l| l.local_addr().ok());
        let pubsub_addr = pubsub_listener.as_ref().and_then(|l| l.local_addr().ok());
        let database_addr = database_listener
            .as_ref()
            .and_then(|l| l.local_addr().ok());
        let hub_addr = hub_listener.as_ref().and_then(|l| l.local_addr().ok());
        let logging_addr = logging_listener.as_ref().and_then(|l| l.local_addr().ok());
        let ui_avoid = super::configured_ports_excluding(&cfg, Some(super::ConfiguredPort::Ui));
        let (ui_listener, ui_note) = match ui::bind(&cfg, &ui_avoid).await? {
            ui::Ui::Bound(listener) => (Some(listener), None),
            ui::Ui::Disabled => (None, None),
            ui::Ui::Unavailable(note) => (None, Some(note)),
        };
        let ui_addr = ui_listener.as_ref().and_then(|l| l.local_addr().ok());
        if !quiet {
            for warning in super::network_exposure_warnings(&[
                ("firestore", grpc_addr),
                ("auth", auth_selected.then_some(http_addr)),
                ("storage", storage_addr),
                ("functions", functions_addr),
                ("hosting", hosting_listener.first().and_then(|l| l.local_addr().ok())),
                ("eventarc", eventarc_addr),
                ("tasks", tasks_addr),
                ("pubsub", pubsub_addr),
                ("database", database_addr),
            ]) {
                errln!("warning: {warning}");
            }
        }
        // A listener on every interface is advertised (environment, Hub, banner) at the
        // loopback address of its family, which is how the official CLI advertises it.
        let connectable = |addr: Option<std::net::SocketAddr>| addr.map(super::connectable);
        let (grpc_addr, http_addr, storage_addr) = (
            connectable(grpc_addr),
            super::connectable(http_addr),
            connectable(storage_addr),
        );
        let addrs = BoundAddrs {
            firestore: grpc_addr,
            auth: auth_selected.then_some(http_addr),
            storage: storage_addr,
            functions: connectable(functions_addr),
            hosting: connectable(hosting_listener.first().and_then(|l| l.local_addr().ok())),
            hosting_sites: hosting_listener
                .iter()
                .filter_map(|listener| listener.local_addr().ok().map(super::connectable))
                .collect(),
            eventarc: connectable(eventarc_addr),
            tasks: connectable(tasks_addr),
            pubsub: connectable(pubsub_addr),
            database: connectable(database_addr),
            hub: hub_addr,
            ui: ui_addr,
            logging: logging_addr,
            control: http_addr,
        };
        plan::check_bound_listeners(&inherited_env, &addrs, want_app_check, quiet, &plan::parent_environment())?;
        // Random secrets: the control token browsers must present, and the secret that ties
        // the runner's HTTP server to this daemon's proxy.
        let control_token = random_secret()?;
        let runner_secret = random_secret()?;
        let storage_admin_capability = random_secret()?;
        let app_check = match app_check_signer {
            Some(signer) => Some(app_check_state(
                &cfg,
                &clock,
                &barrier,
                &control_token,
                signer,
                quiet,
            )?),
            None => None,
        };
        // One gate for the whole daemon; one policy per product from appCheck.services.* and
        // the --only selection (the activation table of specification section 8).
        let app_check_gate = app_check.as_ref().map(|s| s.gate());
        // Row 4 of the activation table: selecting Functions selects its App Check dependency,
        // and the callable trusted protocol is then active for every callable -- including the
        // ones that do not enforce, so valid app context is available to them. The runner is
        // started only after this is known, because it decides whether the runner may run with
        // the `skipTokenVerification` debug feature at all.
        // The development default serves it only where the instrumentation can read the SDK;
        // an App Check the configuration asks for does not get that grace and refuses to start.
        let has_node_codebase = cfg.functions_to_load().iter().any(|codebase| {
            crate::python_functions::codebase_language(codebase)
                != crate::config::RuntimeLanguage::Python
        });
        let callable_trusted_protocol = app_check_gate.is_some()
            && functions_listener.is_some()
            && has_node_codebase
            && (!cfg.app_check.implicit()
                || cfg
                    .functions_to_load()
                    .iter()
                    .filter(|codebase| {
                        crate::python_functions::codebase_language(codebase)
                            != crate::config::RuntimeLanguage::Python
                    })
                    .all(|codebase| {
                        match functions::codebase_callable_trust(codebase) {
                            Ok(()) => true,
                            Err(why) => {
                                if !quiet {
                                    errln!(
                                        "note: functions[{}]: callable App Check is not available ({why}); an enforceAppCheck callable keeps the SDK's own check",
                                        codebase.codebase
                                    );
                                }
                                false
                            }
                        }
                    }));
        // The runner's functions see exactly the services this run selected: an unselected
        // one leaves its variable unset there too, so a handler cannot reach a product the
        // suite is not running.
        let blocking_signer = if let Some(task) = blocking_key {
            let signer = task.await.map_err(|e| format!("blocking RSA key: {e}"))??;
            if !quiet {
                outln!("  blocking tokens:  production (RS256 kid {}), key held in memory only", signer.kid());
            }
            Some(signer)
        } else {
            None
        };
        let functions_runtime = match functions_listener.as_ref() {
            Some(_) => Some(
                functions::start(
                    &cfg,
                    &clock,
                    &backend,
                    &functions::EmulatorHosts {
                        blocking_jwks: blocking_signer.as_ref().map(|signer| signer.jwks().to_string()),
                        app_check: want_app_check.then(|| addrs.control.to_string()),
                        firestore: grpc_addr.map(|a| a.to_string()),
                        auth: addrs.auth.map(|a| a.to_string()),
                        storage: storage_addr.map(|a| a.to_string()),
                        functions: functions_addr.map(|a| a.to_string()),
                        eventarc: eventarc_addr.map(|a| a.to_string()),
                        tasks: tasks_addr.map(|a| a.to_string()),
                        logging: logging_addr.map(|a| a.to_string()),
                        pubsub: pubsub_addr.map(|a| a.to_string()),
                        database: addrs.database.map(|a| a.to_string()),
                        hub: hub_addr.map(|a| a.to_string()),
                        admin_app_check: admin_app_check_verifier(
                            &cfg,
                            app_check_gate.as_ref(),
                            &barrier,
                            &clock,
                        ),
                    },
                    &runner_secret,
                    callable_trusted_protocol,
                )
                .await?,
            ),
            None => None,
        };
        // Auth signing is independent of rules, listener binding and Functions discovery.
        // Await it only after those startup tasks have had the whole key-generation window
        // to make progress; no Auth listener is served until the tasks below are spawned.
        if let Some(task) = auth_key {
            let signer = task.await.map_err(|e| format!("session RSA key: {e}"))??;
            if !quiet {
                outln!(
                    "  id tokens:        RS256 (kid {})   JWKS: http://{}/.well-known/jwks.json",
                    signer.kid(),
                    cfg.http_addr
                );
                outln!("  note: the Firebase Admin SDK verifies only unsigned tokens while FIREBASE_AUTH_EMULATOR_HOST is set; keep auth.idTokenSigning = \"unsigned-emulator\" when the Admin SDK calls verifyIdToken");
            }
            if let Ok(mut store) = auth_store.lock() {
                store.set_signer(signer);
            }
        }
        let assembly = assemble_adapters(BoundStartup {
                cfg,
                config_origin,
                only,
                verbosity,
                import,
                export_on_exit,
                write_missing_indexes,
                quiet,
                clock,
                gateway,
                backend,
                text_indexes,
                faults,
                tenancy,
                auth_store,
                registry,
                rules,
                database_rules,
                storage_rules,
                barrier,
                listeners: Listeners {
                    firestore: grpc_listener,
                    control: http_listener,
                    auth_selected,
                    storage: storage_listener,
                    functions: functions_listener,
        hosting: hosting_listener,
                    eventarc: eventarc_listener,
                    tasks: tasks_listener,
                    pubsub: pubsub_listener,
                    database: database_listener,
                    hub: hub_listener,
                    logging: logging_listener,
                },
                ui_listener,
                ui_note,
                addrs,
                control_token,
                storage_admin_capability,
                app_check,
                app_check_gate,
                callable_trusted_protocol,
                functions_runtime,
                blocking_signer,
            })?;
        let ready = assemble_suite(assembly, exec.is_some())?;
        serve_suite(
            ready,
            exec,
            stops,
            ready_file,
            seed_command,
            seed_ready_file,
            owner_stdin,
        )
        .await
    });
    stop_runtime(runtime);
    match result {
        Ok(code) => ExitCode::from(reportable_exit_code(code)),
        Err(e) => {
            errln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

/// The verifier that answers the Admin SDK App Check questions of the Functions runners: the
/// callable boundary's verifier over the project's current epoch and app registry, under the
/// session admission barrier. `None` without App Check, which leaves the runners untouched.
fn admin_app_check_verifier(
    cfg: &crate::config::RuntimeConfig,
    gate: Option<&fireemu_core_app_check::AppCheckGate>,
    barrier: &Arc<fireemu_core_session::barrier::AdmissionBarrier>,
    clock: &Arc<Mutex<VirtualClock>>,
) -> Option<Arc<dyn fireemu_adapter_functions::admin_app_check::AdminAppCheckVerifier>> {
    let gate = gate?.clone();
    let clock = clock.clone();
    Some(Arc::new(
        fireemu_adapter_functions::admin_app_check::BarrierVerifier::new(
            gate,
            barrier.clone(),
            cfg.auth_project.clone(),
            Arc::new(move || {
                clock
                    .lock()
                    .ok()
                    .map(|c| fireemu_core_types::determinism::Clock::now(&*c))
            }),
            fireemu_core_app_check::admin::AdminPolicy::OWNER_RULINGS,
        ),
    ))
}

fn configured_pubsub_handle(
    handle: fireemu_adapter_pubsub::PubSubHandle,
    cfg: &crate::config::RuntimeConfig,
) -> fireemu_adapter_pubsub::PubSubHandle {
    handle
        .with_paging_policy(match cfg.profile {
            crate::config::CompatibilityProfile::Strict => {
                fireemu_adapter_pubsub::PagingPolicy::Strict
            }
            crate::config::CompatibilityProfile::Emulator => {
                fireemu_adapter_pubsub::PagingPolicy::Emulator
            }
        })
        .with_rest_negative_cache(
            cfg.pubsub_rest_negative_cache == crate::config::RestNegativeCacheMode::Production,
        )
        .with_local_bearer_token(cfg.pubsub_local_bearer_token.clone())
        .with_dead_letter_grants_required(
            cfg.pubsub_dead_letter_authorization == crate::config::DeadLetterAuthorization::Iam,
        )
}

#[cfg(test)]
mod tests {
    /// Frozen-clock audit #4: the same-second revocation hint reaches the log only on a clock
    /// that stands still; other notices are logged either way.
    #[test]
    fn the_same_second_revocation_hint_is_logged_only_on_a_still_clock() {
        use fireemu_core_auth::store::{AuthStore, CredentialNotice, NewUser};
        let start = fireemu_core_types::time::LogicalInstant::from_unix_seconds(1_767_225_600);
        let uid = AuthStore::new(
            "demo-app",
            fireemu_core_types::determinism::SplitMix64::new(1),
            fireemu_core_auth::mfa::TotpPolicy::default(),
        )
        .create_user(NewUser::anonymous(), start)
        .unwrap();
        let notice = CredentialNotice::SameSecondRevocation { uid, at: start };
        for (clock, logged) in [
            (fireemu_core_session::clock::VirtualClock::new(start), 1),
            (
                fireemu_core_session::clock::VirtualClock::following(start),
                0,
            ),
        ] {
            let bus = fireemu_adapter_logging::LogBus::new();
            let sink = super::auth_notice_sink(bus.clone(), Arc::new(Mutex::new(clock)));
            sink(&notice);
            assert_eq!(bus.len(), logged);
        }
    }

    /// User report (0.54.0): a person following the TOTP flow in a browser could not read the
    /// email verification code there (the emulator routes refuse a browser without the control
    /// token). The banner names the Emulator UI's Auth page, which lists the codes.
    #[test]
    fn the_auth_codes_line_points_a_person_at_the_ui_auth_page() {
        let printed = super::auth_codes_line(true, Some("127.0.0.1:4000"));
        assert!(
            printed.contains("printed here as they are issued"),
            "{printed}"
        );
        assert!(
            printed.contains("http://127.0.0.1:4000/ui/auth"),
            "{printed}"
        );
        let silent = super::auth_codes_line(false, Some("127.0.0.1:4000"));
        assert!(silent.contains("not printed"), "{silent}");
        assert!(silent.contains("http://127.0.0.1:4000/ui/auth"), "{silent}");
        for log in [false, true] {
            let without_ui = super::auth_codes_line(log, None);
            assert!(!without_ui.contains("/ui/auth"), "{without_ui}");
            assert!(
                without_ui.starts_with("  auth codes:       "),
                "{without_ui}"
            );
        }
        assert!(super::auth_codes_line(false, None).contains("oobCodes"));
    }

    /// User report (0.54.0): with a pinned or frozen clock, a real authenticator app's codes do
    /// not match, because TOTP is checked at the emulator clock. The banner says so only when
    /// TOTP is on and the clock does not show the wall-clock time.
    #[test]
    fn the_totp_clock_note_appears_only_when_totp_is_on_and_the_clock_leaves_wall_time() {
        use serde_json::json;
        let note = |daemon: serde_json::Value, profile: &str, production_exact: bool| {
            let cfg = crate::config::RuntimeConfig::from_json(&json!({
                "schemaVersion": 1, "profile": profile, "productionExact": production_exact, "daemon": daemon,
            }))
            .unwrap();
            super::totp_clock_note(&cfg)
        };
        let pinned = json!({"clockStart": "2026-01-31T23:59:00Z"});
        let frozen = json!({"clock": "frozen"});
        let running = json!({"clockStart": "2026-01-31T23:59:00Z", "clock": "realtime"});
        for daemon in [&pinned, &frozen, &running] {
            let text = note(daemon.clone(), "strict", false).unwrap_or_default();
            assert!(text.contains("authenticator app"), "{daemon}: {text}");
            assert!(text.contains("daemon.clockStart"), "{daemon}: {text}");
        }
        // A still clock: the advice is to follow real time, not a one-off move (review S3).
        for daemon in [&pinned, &frozen] {
            let text = note(daemon.clone(), "strict", false).unwrap();
            assert!(text.contains("stands still"), "{daemon}: {text}");
            assert!(text.contains("realtime"), "{daemon}: {text}");
            assert!(!text.contains("clock:set"), "{daemon}: {text}");
            assert!(text.contains("clock:resume"), "{daemon}: {text}");
        }
        // A running clock with a pinned start: one move to now is enough.
        let text = note(running.clone(), "strict", false).unwrap();
        assert!(
            text.contains("clock:set") && text.contains("keeps following real time"),
            "{text}"
        );
        // The default clock shows the wall-clock time: no note.
        assert_eq!(note(json!({}), "strict", false), None);
        // No TOTP (production's new project under productionExact, the emulator profile without
        // auth.totp): no note.
        assert_eq!(note(pinned.clone(), "strict", true), None);
        assert_eq!(note(pinned.clone(), "emulator", false), None);
    }

    #[tokio::test]
    async fn auth_and_rules_preparation_runs_while_explicit_app_check_key_is_pending() {
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        };

        let (key_release, key_gate) = tokio::sync::oneshot::channel();
        let key_completed = Arc::new(AtomicBool::new(false));
        let key_completed_in_task = Arc::clone(&key_completed);
        let key_task = tokio::spawn(async move {
            key_gate.await.unwrap();
            key_completed_in_task.store(true, Ordering::Release);
            Ok::<_, String>("signer-ready")
        });
        let (prepared, prepared_rx) = tokio::sync::oneshot::channel();
        let preparation_key_completed = Arc::clone(&key_completed);
        let startup = tokio::spawn(async move {
            super::prepare_auth_rules_while_app_check_key_generates(Some(key_task), || {
                assert!(
                    !preparation_key_completed.load(Ordering::Acquire),
                    "the rules preparation must run before joining the signer"
                );
                let _ = prepared.send(());
                Ok::<_, String>("auth-and-rules-ready")
            })
            .await
        });

        tokio::time::timeout(std::time::Duration::from_secs(1), prepared_rx)
            .await
            .expect("Auth and Rules preparation starts while signing is pending")
            .unwrap();
        assert!(
            !startup.is_finished(),
            "readiness still requires the explicit signer"
        );

        key_release.send(()).unwrap();
        let (prepared, signer) = startup.await.unwrap().unwrap();
        assert_eq!(prepared, "auth-and-rules-ready");
        assert_eq!(signer, Some("signer-ready"));
    }

    #[tokio::test]
    async fn explicit_key_errors_keep_precedence_over_auth_and_rules_errors() {
        let (key_release, key_gate) = tokio::sync::oneshot::channel();
        let key_task = tokio::spawn(async move {
            key_gate.await.unwrap();
            Err::<(), _>("key generation failed".to_owned())
        });
        let (prepared, prepared_rx) = tokio::sync::oneshot::channel();
        let startup = tokio::spawn(async move {
            super::prepare_auth_rules_while_app_check_key_generates(Some(key_task), || {
                let _ = prepared.send(());
                Err::<(), _>("rules compilation failed".to_owned())
            })
            .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(1), prepared_rx)
            .await
            .expect("rules preparation runs while the explicit key is generated")
            .unwrap();
        assert!(
            !startup.is_finished(),
            "the key task must still be awaited after a rules error"
        );
        key_release.send(()).unwrap();
        assert_eq!(startup.await.unwrap().unwrap_err(), "key generation failed");
    }

    /// Replays each generated PICT row through both production startup ordering helpers so the
    /// baseline/launch settings remain linked to the explicit/implicit key preparation case.
    #[tokio::test]
    async fn generated_pict_startup_rows_replay_combined_startup_settings() {
        struct Case<'a> {
            baseline: &'a str,
            scan: &'a str,
            launch: &'a str,
            app_check: &'a str,
            preparation: &'a str,
        }

        let fixture = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/startup_performance.generated.tsv"),
        )
        .expect("read startup PICT fixture");
        let mut lines = fixture
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'));
        assert_eq!(
            lines.next(),
            Some("Baseline\tScan\tLaunch\tAppCheck\tPreparation")
        );
        let mut cases = 0;
        for line in lines {
            let fields = line.split('\t').collect::<Vec<_>>();
            assert_eq!(fields.len(), 5, "malformed PICT row: {line}");
            let case = Case {
                baseline: fields[0],
                scan: fields[1],
                launch: fields[2],
                app_check: fields[3],
                preparation: fields[4],
            };
            let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let scan_events = std::sync::Arc::clone(&events);
            let launch_events = std::sync::Arc::clone(&events);
            let started = crate::functions::baseline_then_start(
                std::slice::from_ref(&case),
                |case| case.baseline == "supervised",
                |case| {
                    let scan_ok = case.scan == "ok";
                    let events = std::sync::Arc::clone(&scan_events);
                    Box::pin(async move {
                        events.lock().unwrap().push("scan");
                        if scan_ok {
                            Ok(())
                        } else {
                            Err("scan failed".to_owned())
                        }
                    })
                        as std::pin::Pin<
                            Box<dyn std::future::Future<Output = Result<(), String>> + Send>,
                        >
                },
                |case, _| {
                    launch_events.lock().unwrap().push("launch");
                    if case.launch == "ok" {
                        Ok(())
                    } else {
                        Err("launch failed".to_owned())
                    }
                },
            )
            .await;
            assert_eq!(
                *events.lock().unwrap(),
                if case.baseline == "supervised" {
                    vec!["scan", "launch"]
                } else {
                    vec!["launch"]
                },
                "baseline/launch PICT factors: {line}"
            );
            assert_eq!(started.len(), 1);
            assert_eq!(started[0].0.is_some(), case.baseline == "supervised");
            assert_eq!(
                started[0].0.as_ref().is_some_and(Result::is_err),
                case.scan == "error" && case.baseline == "supervised"
            );
            assert_eq!(started[0].1.is_err(), case.launch == "error");

            let task = (case.app_check == "explicit").then(|| {
                tokio::spawn(async {
                    tokio::task::yield_now().await;
                    Ok::<_, String>("explicit-key")
                })
            });
            let (prepared, signer) =
                super::prepare_auth_rules_while_app_check_key_generates(task, || {
                    if case.preparation == "slow" {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                    Ok((case.app_check == "explicit", case.preparation == "slow"))
                })
                .await
                .unwrap();
            assert_eq!(
                prepared,
                (case.app_check == "explicit", case.preparation == "slow")
            );
            assert_eq!(
                signer,
                (case.app_check == "explicit").then_some("explicit-key")
            );
            cases += 1;
        }
        assert_eq!(cases, 7, "all generated PICT rows must run");
    }

    #[tokio::test]
    async fn the_clock_ticker_publishes_the_running_time_until_the_clock_is_gone() {
        use fireemu_core_session::clock::{ClockObserver, VirtualClock};
        use fireemu_core_types::time::LogicalInstant;
        use std::sync::{Arc, Mutex};
        let reading = Arc::new(Mutex::new(0_i128));
        let source = reading.clone();
        let mut clock = VirtualClock::following_with(
            LogicalInstant::from_unix_seconds(1_800_000_000),
            Arc::new(move || *source.lock().unwrap()),
            0,
        );
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = seen.clone();
        let observer: Arc<ClockObserver> =
            Arc::new(move |snapshot| sink.lock().unwrap().push(snapshot));
        clock.observe(&observer);
        let clock = Arc::new(Mutex::new(clock));
        let ticker = tokio::spawn(super::clock_ticker(Arc::downgrade(&clock)));
        tokio::time::sleep(super::CLOCK_TICK * 3).await;
        assert_eq!(
            seen.lock().unwrap().len(),
            1,
            "no time has passed: nothing to publish"
        );
        *reading.lock().unwrap() = 7_000_000_000;
        tokio::time::sleep(super::CLOCK_TICK * 3).await;
        {
            let seen = seen.lock().unwrap();
            assert_eq!(seen.len(), 2, "the running time is published once");
            assert_eq!(seen[1].elapsed_nanos, 7_000_000_000);
            assert_eq!(seen[1].revision, 1);
        }
        drop(clock);
        tokio::time::timeout(super::CLOCK_TICK * 5, ticker)
            .await
            .expect("the ticker stops with its clock")
            .unwrap();
    }

    #[tokio::test]
    async fn the_daemon_clock_follows_the_wall_clock_unless_frozen() {
        use fireemu_core_session::clock::ClockObserver;
        use std::sync::{Arc, Mutex};
        let config = |clock: &str| {
            crate::config::RuntimeConfig::from_json(&serde_json::json!({
                "schemaVersion": 1,
                "daemon": {"clockStart": "2026-01-01T00:00:00Z", "clock": clock},
            }))
            .unwrap()
        };
        let start = config("realtime").clock_start;
        let revisions = |clock: &Arc<Mutex<fireemu_core_session::clock::VirtualClock>>| {
            let seen = Arc::new(Mutex::new(Vec::new()));
            let sink = seen.clone();
            let observer: Arc<ClockObserver> =
                Arc::new(move |snapshot| sink.lock().unwrap().push(snapshot.revision));
            clock.lock().unwrap().observe(&observer);
            (seen, observer)
        };
        // Following: a reading five seconds old puts the clock five seconds in, and the ticker
        // publishes that to an observer.
        let five_seconds_ago = super::wall_nanos_of(std::time::SystemTime::now()) - 5_000_000_000;
        let running = super::make_clock(&config("realtime"), Some(five_seconds_ago));
        let (seen, _observer) = revisions(&running);
        let elapsed = running.lock().unwrap().now_for_test().as_nanos() - start.as_nanos();
        assert!(
            (5_000_000_000..6_000_000_000).contains(&elapsed),
            "{elapsed}"
        );
        tokio::time::sleep(super::CLOCK_TICK * 3).await;
        assert!(
            seen.lock().unwrap().len() >= 2,
            "the ticker publishes the running time"
        );
        // Frozen: it stands still and nothing ticks.
        let frozen = super::make_clock(&config("frozen"), Some(five_seconds_ago));
        let (seen, _observer) = revisions(&frozen);
        tokio::time::sleep(super::CLOCK_TICK * 3).await;
        assert_eq!(frozen.lock().unwrap().now_for_test(), start);
        assert_eq!(seen.lock().unwrap().len(), 1);
        // Resumed at runtime, the same ticker publishes the running time; synced, it shows
        // the wall clock's time.
        frozen.lock().unwrap().resume().unwrap();
        tokio::time::sleep(super::CLOCK_TICK * 3).await;
        assert!(
            seen.lock().unwrap().len() >= 3,
            "{:?}",
            seen.lock().unwrap()
        );
        let wall = frozen.lock().unwrap().read_wall().unwrap();
        let wall_now = super::wall_nanos_of(std::time::SystemTime::now());
        assert!((wall_now - wall.instant.as_nanos()).abs() < 1_000_000_000);
        frozen.lock().unwrap().resume_at_wall(wall, true).unwrap();
        // The synced clock reads the wall clock: no lag between two reads of each.
        let before = super::wall_nanos_of(std::time::SystemTime::now());
        let shown = frozen.lock().unwrap().now_for_test().as_nanos();
        let after = super::wall_nanos_of(std::time::SystemTime::now());
        assert!(
            (before..=after).contains(&shown),
            "{before} {shown} {after}"
        );
    }

    #[test]
    fn the_clock_mode_line_names_the_mode_and_the_route_that_switches_it() {
        let config = |daemon: serde_json::Value| {
            crate::config::RuntimeConfig::from_json(
                &serde_json::json!({"schemaVersion": 1, "daemon": daemon}),
            )
            .unwrap()
        };
        let frozen = super::clock_mode_line(&config(serde_json::json!({"clock": "frozen"})));
        assert!(
            frozen.contains("frozen") && frozen.contains("clock:resume"),
            "{frozen}"
        );
        assert!(frozen.contains("syncToRealTime"), "{frozen}");
        let pinned = super::clock_mode_line(&config(
            serde_json::json!({"clockStart": "2026-01-01T00:00:00Z"}),
        ));
        assert_eq!(pinned, frozen, "a pinned start freezes the clock");
        let running = super::clock_mode_line(&config(serde_json::json!({})));
        assert!(
            running.contains("following real time") && running.contains("clock:freeze"),
            "{running}"
        );
    }

    #[tokio::test]
    async fn a_shutdown_stage_is_bounded() {
        use std::time::Duration;
        let done = super::bounded_stage("a quick stage", Duration::from_secs(5), async { 7 }).await;
        assert_eq!(done, Some(7));
        let slow = super::bounded_stage("a slow stage", Duration::from_secs(5), async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            9
        })
        .await;
        assert_eq!(slow, Some(9), "a stage inside its bound is waited for");
        let started = std::time::Instant::now();
        let late = super::bounded_stage(
            "a stuck stage",
            Duration::from_millis(50),
            std::future::pending::<()>(),
        )
        .await;
        assert_eq!(late, None);
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn stopping_the_runtime_lets_a_running_blocking_task_finish() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        use std::time::Duration;
        // An export in flight when the daemon is told to stop runs on the runtime's blocking
        // pool; it must finish its write, not be abandoned half way.
        let runtime = super::build_runtime().unwrap();
        let written = Arc::new(AtomicBool::new(false));
        let flag = written.clone();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        runtime.spawn_blocking(move || {
            started_tx.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(400));
            flag.store(true, Ordering::SeqCst);
        });
        started_rx.recv().unwrap();
        super::stop_runtime(runtime);
        assert!(
            written.load(Ordering::SeqCst),
            "the blocking task was cut off"
        );
    }

    #[test]
    fn wall_readings_count_nanoseconds_since_the_epoch() {
        use std::time::{Duration, SystemTime, UNIX_EPOCH};
        assert_eq!(super::wall_nanos_of(UNIX_EPOCH), 0);
        assert_eq!(
            super::wall_nanos_of(UNIX_EPOCH + Duration::new(1_800_000_000, 100)),
            1_800_000_000_000_000_100
        );
        assert_eq!(super::wall_nanos_of(UNIX_EPOCH - Duration::from_secs(1)), 0);
        assert!(super::wall_nanos_of(SystemTime::now()) > 1_700_000_000_000_000_000);
    }

    /// The Admin SDK verifier is the callable boundary's verifier for the configured project, on
    /// the virtual clock, with the owner rulings applied in every profile: a future `iat`
    /// verifies (as in production) and an unknown or disabled app does not.
    #[test]
    fn the_admin_app_check_verifier_follows_project_clock_and_rulings() {
        use crate::sessions::tests::{gate, token_for, APP_ID};
        use fireemu_adapter_functions::admin_app_check::Reply;
        use fireemu_core_app_check::admin::{AdminRejection, AdminVerdict};
        use fireemu_core_session::barrier::AdmissionBarrier;
        use fireemu_core_session::clock::VirtualClock;
        use fireemu_core_types::time::LogicalInstant;
        use std::sync::{Arc, Mutex};

        let issued_at = LogicalInstant::from_unix_seconds(1_788_004_860);
        let config = |profile: &str, project: &str| {
            let mut cfg = crate::config::RuntimeConfig::from_json(&serde_json::json!({
                "schemaVersion": 1, "profile": profile,
            }))
            .unwrap();
            cfg.auth_project = project.to_owned();
            cfg
        };
        let gate = gate();
        let token = token_for(&gate, "demo-app", APP_ID);
        let barrier = Arc::new(AdmissionBarrier::new());
        let at = |instant| Arc::new(Mutex::new(VirtualClock::new(instant)));
        let verifier = |cfg: &crate::config::RuntimeConfig, clock: &Arc<Mutex<VirtualClock>>| {
            super::admin_app_check_verifier(cfg, Some(&gate), &barrier, clock).unwrap()
        };
        let accept = Reply::Verdict(AdminVerdict::Accept);
        let refuse = |reason| Reply::Verdict(AdminVerdict::Reject(reason));

        // Without App Check there is no verifier at all.
        let cfg = config("strict", "demo-app");
        assert!(super::admin_app_check_verifier(&cfg, None, &barrier, &at(issued_at)).is_none());
        // The configured project, on the virtual clock.
        let now = at(issued_at);
        assert_eq!(verifier(&cfg, &now).verify("demo-app", &token), accept);
        assert_eq!(
            verifier(&cfg, &now).verify("demo-second", &token),
            refuse(AdminRejection::NoMatchingKid)
        );
        let late = at(LogicalInstant::from_unix_seconds(1_788_004_860 + 3600));
        assert_eq!(
            verifier(&cfg, &late).verify("demo-app", &token),
            refuse(AdminRejection::TokenExpired)
        );
        // A verifier built for another project never reads demo-app's state.
        assert_eq!(
            verifier(&config("strict", "demo-second"), &now).verify("demo-app", &token),
            refuse(AdminRejection::NoMatchingKid)
        );
        // D3 in every profile and under productionExact: a future iat verifies.
        let early = at(LogicalInstant::from_unix_seconds(1_788_004_860 - 60));
        let mut exact = config("strict", "demo-app");
        exact.set_production_exact(true);
        for cfg in [
            config("strict", "demo-app"),
            config("emulator", "demo-app"),
            exact,
        ] {
            assert_eq!(verifier(&cfg, &early).verify("demo-app", &token), accept);
        }
        // An unreadable clock is unavailable, never an acceptance.
        let poisoned = at(issued_at);
        let held = poisoned.clone();
        let _ = std::thread::spawn(move || {
            let _guard = held.lock().unwrap();
            panic!("poison the clock");
        })
        .join();
        assert_eq!(
            verifier(&cfg, &poisoned).verify("demo-app", &token),
            Reply::Unavailable
        );
    }

    #[test]
    fn rest_negative_cache_setting_reaches_the_pubsub_handle() {
        for (config, enabled) in [
            (serde_json::json!({}), false),
            (serde_json::json!({"profile": "emulator"}), false),
            (serde_json::json!({"productionExact": true}), false),
            (
                serde_json::json!({"productionExact": true, "pubsub": {"restNegativeCache": "off"}}),
                false,
            ),
            (
                serde_json::json!({"pubsub": {"restNegativeCache": "production"}}),
                true,
            ),
            (
                serde_json::json!({"productionExact": true, "pubsub": {"restNegativeCache": "production"}}),
                true,
            ),
        ] {
            let mut input = config;
            input["schemaVersion"] = serde_json::json!(1);
            let cfg = crate::config::RuntimeConfig::from_json(&input).unwrap();
            let handle = super::configured_pubsub_handle(
                fireemu_adapter_pubsub::PubSubHandle::new(
                    std::sync::Arc::new(std::sync::Mutex::new(
                        fireemu_core_pubsub::PubSubState::new(1),
                    )),
                    std::sync::Arc::new(std::sync::Mutex::new(
                        fireemu_core_session::clock::VirtualClock::new(
                            fireemu_core_types::time::LogicalInstant::from_unix_seconds(0),
                        ),
                    )),
                    None,
                ),
                &cfg,
            );
            assert_eq!(handle.rest_negative_cache_enabled(), enabled, "{input}");
        }
    }

    /// PS-01: the configuration decides whether dead-letter forwarding needs production's
    /// grants. Strict forwards without them by default; `productionExact` (and the key) ask for
    /// them; the emulator profile never does.
    #[test]
    fn dead_letter_authorization_reaches_the_pubsub_state() {
        for (config, authorized) in [
            (serde_json::json!({}), true),
            (serde_json::json!({"profile": "strict"}), true),
            (serde_json::json!({"productionExact": true}), false),
            (
                serde_json::json!({"pubsub": {"deadLetterAuthorization": "iam"}}),
                false,
            ),
            (
                serde_json::json!({"productionExact": true, "pubsub": {"deadLetterAuthorization": "implicit"}}),
                true,
            ),
            (serde_json::json!({"profile": "emulator"}), true),
            // Naming a project number is asking to have its service agent granted.
            (
                serde_json::json!({"pubsub": {"projectNumbers": {"demo-p": "123456789"}}}),
                false,
            ),
            (
                serde_json::json!({"pubsub": {"projectNumbers": {"demo-p": "123456789"}, "deadLetterAuthorization": "implicit"}}),
                true,
            ),
            (
                serde_json::json!({"profile": "emulator", "pubsub": {"projectNumbers": {"demo-p": "123456789"}}}),
                true,
            ),
        ] {
            let mut input = serde_json::json!({"schemaVersion": 1});
            for (key, value) in config.as_object().unwrap() {
                input[key] = value.clone();
            }
            let cfg = crate::config::RuntimeConfig::from_json(&input).unwrap();
            let state = std::sync::Arc::new(std::sync::Mutex::new(
                fireemu_core_pubsub::PubSubState::new(1),
            ));
            let _handle = super::configured_pubsub_handle(
                fireemu_adapter_pubsub::PubSubHandle::new(
                    state.clone(),
                    std::sync::Arc::new(std::sync::Mutex::new(
                        fireemu_core_session::clock::VirtualClock::new(
                            fireemu_core_types::time::LogicalInstant::from_unix_seconds(0),
                        ),
                    )),
                    None,
                ),
                &cfg,
            );
            let source =
                fireemu_core_pubsub::name::SubscriptionName::new("demo-p", "sub-a").unwrap();
            let dead = fireemu_core_pubsub::name::TopicName::new("demo-p", "dead").unwrap();
            assert_eq!(
                state.lock().unwrap().dead_letter_authorized(&source, &dead),
                authorized,
                "{config}"
            );
        }
        // Only the key's own spelling is accepted, and only the strict profile may ask for iam.
        for bad in [
            serde_json::json!({"pubsub": {"deadLetterAuthorization": "grants"}}),
            serde_json::json!({"profile": "emulator", "pubsub": {"deadLetterAuthorization": "iam"}}),
        ] {
            let mut input = serde_json::json!({"schemaVersion": 1});
            for (key, value) in bad.as_object().unwrap() {
                input[key] = value.clone();
            }
            assert!(
                crate::config::RuntimeConfig::from_json(&input).is_err(),
                "{bad}"
            );
        }
    }

    /// Under `iam` the default project gets a service-agent number when none is configured, so
    /// the grants can be named; a configured number is kept.
    #[test]
    fn iam_dead_letters_name_a_project_number_for_the_default_project() {
        let derive = |extra: serde_json::Value| {
            let mut input =
                serde_json::json!({"schemaVersion": 1, "daemon": {"authProject": "demo-dl"}});
            for (key, value) in extra.as_object().unwrap() {
                input[key] = value.clone();
            }
            crate::pubsub_project_numbers(&crate::config::RuntimeConfig::from_json(&input).unwrap())
        };
        assert!(derive(serde_json::json!({})).is_empty());
        let derived = derive(serde_json::json!({"productionExact": true}));
        let number = derived.get("demo-dl").expect("a derived number");
        assert_eq!(
            number.parse::<u64>().unwrap(),
            fireemu_adapter_functions::eventarc_channels::project_number("demo-dl")
        );
        let configured = derive(serde_json::json!({
            "productionExact": true, "pubsub": {"projectNumbers": {"demo-dl": "424242"}}
        }));
        assert_eq!(configured["demo-dl"], "424242");
        let from_auth = derive(serde_json::json!({
            "productionExact": true, "daemon": {"authProject": "demo-dl", "authProjectNumbers": {"demo-dl": "777"}}
        }));
        assert_eq!(from_auth["demo-dl"], "777");
    }

    #[tokio::test]
    async fn pubsub_daemon_configuration_reaches_transport_admission() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for (profile, configured, expected) in [
            ("strict", true, "403"),
            ("strict", false, "404"),
            ("emulator", true, "404"),
        ] {
            let mut input = serde_json::json!({"schemaVersion":1,"firestore":{"edition":"standard","apiMode":"native"},"profile":profile});
            if configured {
                input["pubsub"] =
                    serde_json::json!({"authentication":{"localBearerToken":"fixture-token"}});
            }
            let cfg = crate::config::RuntimeConfig::from_json(&input).unwrap();
            let handle = super::configured_pubsub_handle(
                fireemu_adapter_pubsub::PubSubHandle::new(
                    std::sync::Arc::new(std::sync::Mutex::new(
                        fireemu_core_pubsub::PubSubState::new(99),
                    )),
                    std::sync::Arc::new(std::sync::Mutex::new(
                        fireemu_core_session::clock::VirtualClock::new(
                            fireemu_core_types::time::LogicalInstant::from_unix_seconds(0),
                        ),
                    )),
                    None,
                ),
                &cfg,
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let task = tokio::spawn(fireemu_adapter_pubsub::serve_pubsub(listener, handle));
            let response = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
                stream.write_all(b"GET /v1/projects/demo-app/topics/missing HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.unwrap();
                let mut response = Vec::new(); stream.read_to_end(&mut response).await.unwrap(); response
            }).await;
            task.abort();
            let _ = task.await;
            let response = String::from_utf8(response.unwrap()).unwrap();
            assert_eq!(response.split_whitespace().nth(1), Some(expected));
        }
    }

    /// The per-name warnings name the resource; past the limit a single line says the rest are
    /// suppressed.
    #[test]
    fn no_rules_warnings_name_the_resource_and_the_suppression() {
        use super::{firestore_no_rules_warning, storage_no_rules_warning, NoticeEvent};
        let first = firestore_no_rules_warning(NoticeEvent::First("(default)"));
        assert!(first.starts_with("warning: firestore:") && first.contains("\"(default)\""));
        let first = storage_no_rules_warning(NoticeEvent::First("b.appspot.com"));
        assert!(first.starts_with("warning: storage:") && first.contains("\"b.appspot.com\""));
        for (line, what) in [
            (
                firestore_no_rules_warning(NoticeEvent::Suppressed),
                "warning: firestore: further no-rules warnings are suppressed (32 databases",
            ),
            (
                storage_no_rules_warning(NoticeEvent::Suppressed),
                "warning: storage: further no-rules warnings are suppressed (32 buckets",
            ),
        ] {
            assert!(line.starts_with(what), "{line}");
        }
    }

    /// A named database is not unblocked by the `(default)` database's three ways of loading
    /// rules, so its warning names its own route and the `firebase.json` entry.
    #[test]
    fn the_no_rules_warning_of_a_named_database_names_its_own_route() {
        use super::{firestore_no_rules_warning, NoticeEvent};
        let default = firestore_no_rules_warning(NoticeEvent::First("(default)"));
        assert!(default.contains("PUT /v1/rules"), "{default}");
        assert!(!default.contains("/databases/"), "{default}");
        let named = firestore_no_rules_warning(NoticeEvent::First("reports"));
        assert!(
            named.contains("PUT /emulator/v1/projects/{project}/databases/reports:securityRules")
                && named.contains("firestore array of firebase.json")
                && !named.contains("PUT /v1/rules"),
            "{named}"
        );
    }

    #[test]
    fn the_undeclared_bucket_note_names_the_bucket_and_the_way_to_silence_it() {
        use super::{storage_unknown_bucket_note, NoticeEvent};
        let first = storage_unknown_bucket_note(NoticeEvent::First("typo-bucket"));
        assert!(first.starts_with("note: storage:"), "{first}");
        assert!(first.contains("\"typo-bucket\""), "{first}");
        assert!(
            first.contains("404") && first.contains("storage.buckets"),
            "{first}"
        );
        assert!(
            first.contains("storage.undeclaredBuckets") && first.contains("\"refuse\""),
            "{first}"
        );
        let suppressed = storage_unknown_bucket_note(NoticeEvent::Suppressed);
        assert!(
            suppressed.starts_with(
                "note: storage: further undeclared-bucket notes are suppressed (32 buckets"
            ),
            "{suppressed}"
        );
    }

    #[test]
    fn the_strict_profile_waits_20_s_on_both_clocks_and_the_emulator_profile_15_s_on_the_wall_clock(
    ) {
        use crate::config::CompatibilityProfile::{Emulator, Strict};

        assert_eq!(
            super::contention_for(Strict),
            (std::time::Duration::from_secs(20), true)
        );
        assert_eq!(
            super::contention_for(Emulator),
            (std::time::Duration::from_secs(15), false)
        );
    }

    use std::sync::{Arc, Mutex};

    use fireemu_adapter_logging::wire::build_bundle;
    use fireemu_core_auth::mfa::TotpPolicy;
    use fireemu_core_auth::password_policy::{
        default_allowed_non_alphanumeric, EnforcementState, PasswordPolicy,
    };
    use fireemu_core_auth::signup_quota::{
        QuotaAlgorithm, QuotaMode, SignupQuotaConfig, TemporaryQuota,
    };
    use fireemu_core_auth::store::{AuthPrincipal, AuthRegistry, AuthStore, ProjectAuthConfig};
    use fireemu_core_types::determinism::SplitMix64;
    use fireemu_core_types::time::LogicalInstant;
    use serde_json::json;

    use super::auth_startup::{
        apply_auth_config_overrides, apply_auth_password_policy_overrides, auth_project_config,
        auth_sign_in_config, auth_signup_quota_config, reapply_explicit_auth_config,
        reapply_explicit_auth_password_policies, reapply_explicit_auth_quota,
    };
    use super::{
        blocking_auth_bridge_settings, blocking_auth_selection, close_functions_source_admission,
        function_log_input, idp_assertion_policy,
    };

    /// The token `@firebase/rules-unit-testing`'s `authenticatedContext(sub)` sends
    /// (`createMockUserToken`): unsigned, `iat: 0`, `exp: 3600`, an unknown subject.
    fn mock_user_token(sub: &str, project: &str) -> String {
        use fireemu_core_auth::jwt::base64url_encode;
        let payload = json!({
            "iss": format!("https://securetoken.google.com/{project}"),
            "aud": project, "iat": 0, "exp": 3600, "auth_time": 0,
            "sub": sub, "user_id": sub,
            "firebase": {"sign_in_provider": "custom", "identities": {}},
        });
        format!(
            "{}.{}.",
            base64url_encode(br#"{"alg":"none","type":"JWT"}"#),
            base64url_encode(payload.to_string().as_bytes())
        )
    }

    fn rules_inputs() -> (
        Arc<Mutex<AuthStore>>,
        Arc<Mutex<fireemu_core_session::clock::VirtualClock>>,
    ) {
        (
            Arc::new(Mutex::new(AuthStore::new(
                "demo-app",
                SplitMix64::new(1),
                TotpPolicy::default(),
            ))),
            Arc::new(Mutex::new(fireemu_core_session::clock::VirtualClock::new(
                LogicalInstant::from_unix_seconds(1_788_004_860),
            ))),
        )
    }

    /// The Firestore enforcer takes `auth.allowUnsignedIdTokens` explicitly in both profiles:
    /// an explicit `false` never falls back to the emulator profile's default admission.
    #[test]
    fn the_firestore_enforcer_takes_the_unsigned_id_token_setting_in_both_profiles() {
        use fireemu_adapter_grpc::rules::{Principal, RulesEnforcer};
        use fireemu_core_rules::runtime::RulesetSlot;

        let bearer = format!("Bearer {}", mock_user_token("alice", "demo-app"));
        for profile in ["strict", "emulator"] {
            for allow in [true, false] {
                let cfg = crate::config::RuntimeConfig::from_json(&json!({
                    "schemaVersion": 1, "profile": profile,
                    "auth": {"allowUnsignedIdTokens": allow},
                }))
                .unwrap();
                let (auth, clock) = rules_inputs();
                let enforcer = super::firestore_profile_settings(
                    RulesEnforcer::new(Arc::new(RulesetSlot::default()), auth, clock),
                    &cfg,
                );
                let admitted = matches!(
                    enforcer.principal_from_authorization_for_project(Some(&bearer), "demo-app"),
                    Ok(Principal::User(_))
                );
                assert_eq!(admitted, allow, "{profile}, allowUnsignedIdTokens {allow}");
            }
        }
    }

    /// Callable Functions never take `auth.allowUnsignedIdTokens`: the verifier the daemon
    /// builds for them refuses an unsigned mock token as a callable identity, in both profiles
    /// and with the setting on (its default).
    #[test]
    fn the_callable_verifier_never_admits_an_unsigned_mock_token() {
        use fireemu_adapter_grpc::rules::Principal;

        let bearer = format!("Bearer {}", mock_user_token("alice", "demo-app"));
        let (auth, clock) = rules_inputs();
        let registry = Arc::new(AuthRegistry::new("demo-app", auth.clone()));
        let verifier = super::callable_auth_verifier(&auth, &clock, &registry);
        assert!(!matches!(
            verifier.principal_from_authorization(Some(&bearer)),
            Ok(Principal::User(_))
        ));
        assert!(!matches!(
            verifier.principal_from_authorization_for_project(Some(&bearer), "demo-app"),
            Ok(Principal::User(_))
        ));
    }

    #[test]
    fn only_dropped_denial_lines_are_reported() {
        assert_eq!(super::dropped_denials_note(0), None);
        assert_eq!(
            super::dropped_denials_note(3).as_deref(),
            Some("note: 3 Security Rules denial line(s) were dropped while stderr was not read")
        );
    }

    /// The denial log never blocks its caller, even past its queue, and the shutdown's flush
    /// returns within its limit.
    #[test]
    fn the_denial_log_never_blocks_and_its_flush_is_bounded() {
        let (log, flush) = super::denial_line_writer();
        let denial = fireemu_core_rules::denial::RulesDenial {
            service: "firestore",
            location: "database (default)".to_owned(),
            method: "get",
            path: "notes/n1".to_owned(),
            uid: None,
            reason: "no allow statement evaluated to true".to_owned(),
            conditions: Vec::new(),
        };
        let started = std::time::Instant::now();
        for _ in 0..(3 * super::DENIAL_LINE_QUEUE) {
            log(&denial);
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        let started = std::time::Instant::now();
        flush();
        assert!(started.elapsed() <= super::DENIAL_FLUSH_LIMIT + std::time::Duration::from_secs(1));
    }

    /// Firestore ends an end user's `Listen` stream an hour after it opened only when
    /// `productionExact` or `firestore.listenStreamLifetime` asks for production's hour.
    #[test]
    fn only_production_exact_or_the_key_ends_a_listen_stream_after_an_hour() {
        use fireemu_adapter_grpc::rules::{Principal, RulesEnforcer};
        use fireemu_core_rules::runtime::RulesetSlot;
        use fireemu_core_rules::value::AuthContext;
        use fireemu_core_session::clock::VirtualClock;

        let start = LogicalInstant::from_unix_seconds(1_788_004_860);
        let user = Principal::User(AuthContext {
            uid: "held".to_owned(),
            token: std::collections::BTreeMap::new(),
        });
        let hour = Some(LogicalInstant::from_unix_seconds(1_788_008_460));
        for (profile, deadline) in [
            (json!({"profile": "strict", "productionExact": true}), hour),
            (
                json!({"profile": "strict", "firestore": {"listenStreamLifetime": "oneHour"}}),
                hour,
            ),
            (json!({"profile": "strict"}), None),
            (json!({"profile": "emulator"}), None),
        ] {
            let mut document = json!({"schemaVersion": 1});
            for (key, value) in profile.as_object().unwrap() {
                document[key] = value.clone();
            }
            let cfg = crate::config::RuntimeConfig::from_json(&document).unwrap();
            let enforcer = super::firestore_profile_settings(
                RulesEnforcer::new(
                    Arc::new(RulesetSlot::default()),
                    Arc::new(Mutex::new(AuthStore::new(
                        "demo-app",
                        SplitMix64::new(1),
                        fireemu_core_auth::mfa::TotpPolicy::default(),
                    ))),
                    Arc::new(Mutex::new(VirtualClock::new(start))),
                ),
                &cfg,
            );
            assert_eq!(
                enforcer.listen_stream_deadline(&user),
                deadline,
                "{profile}"
            );
            assert_eq!(enforcer.listen_stream_deadline(&Principal::Anonymous), None);
            assert_eq!(enforcer.listen_stream_deadline(&Principal::Owner), None);
        }
    }

    #[test]
    fn auth_project_config_propagates_all_default_settings() {
        let cfg = crate::config::RuntimeConfig::from_json(&json!({
            "schemaVersion": 1,
            "auth": {
                "signIn": {"allowDuplicateEmails": true},
                "client": {"permissions": {
                    "disabledUserSignup": true,
                    "disabledUserDeletion": true
                }},
                "improvedEmailPrivacy": false
            }
        }))
        .expect("valid Auth settings");

        assert_eq!(
            auth_project_config(&cfg),
            ProjectAuthConfig {
                allow_duplicate_emails: true,
                enable_improved_email_privacy: false,
                disabled_user_signup: true,
                disabled_user_deletion: true,
            }
        );
    }

    #[test]
    fn auth_sign_in_config_applies_only_the_configured_providers() {
        let cfg = crate::config::RuntimeConfig::from_json(&json!({
            "schemaVersion": 1,
            "auth": {"signIn": {
                "anonymous": {"enabled": false},
                "phoneNumber": {"testPhoneNumbers": {"+16505550101": "123456"}},
            }},
        }))
        .expect("valid Auth settings");
        let config = auth_sign_in_config(&cfg);
        assert!(config.email_enabled && !config.password_required && config.phone_enabled);
        assert!(!config.anonymous_enabled);
        assert_eq!(
            config
                .test_phone_numbers
                .get("+16505550101")
                .map(String::as_str),
            Some("123456")
        );
        let defaults = crate::config::RuntimeConfig::from_json(&json!({"schemaVersion": 1}))
            .expect("defaults");
        assert_eq!(
            auth_sign_in_config(&defaults),
            fireemu_core_auth::store::SignInConfig::default()
        );
    }

    #[test]
    fn auth_quota_config_maps_temporary_override_without_losing_mode() {
        let cfg = crate::config::RuntimeConfig::from_json(&json!({
            "schemaVersion": 1,
            "auth": {
                "quota": {"signUpQuotaConfig": {
                    "quota": "2",
                    "startTime": "2030-01-01T00:00:00Z",
                    "quotaDuration": "3600s"
                }},
                "quotaSimulation": {
                    "mode": "enforce",
                    "defaultQuotaPerHour": 17,
                    "maxTrackedBuckets": 8
                }
            }
        }))
        .expect("valid quota settings");
        let quota = auth_signup_quota_config(&cfg).expect("quota conversion");

        assert_eq!(quota.mode, QuotaMode::Enforce);
        assert_eq!(quota.default_quota_per_hour, 17);
        assert_eq!(quota.max_tracked_buckets, 8);
        assert_eq!(quota.temporary.expect("temporary quota").quota, 2);
    }

    #[test]
    fn explicit_quota_settings_override_imported_configuration_without_usage_reset() {
        let cfg = crate::config::RuntimeConfig::from_json(&json!({
            "schemaVersion": 1,
            "auth": {
                "quota": {"signUpQuotaConfig": null},
                "quotaSimulation": {"mode": "enforce", "defaultQuotaPerHour": 7}
            }
        }))
        .expect("valid explicit quota settings");
        assert!(cfg.auth_signup_quota_explicit);
        assert!(cfg.auth_quota_simulation_explicit);

        let registry = AuthRegistry::new(
            "demo-app",
            Arc::new(Mutex::new(AuthStore::new(
                "demo-app",
                SplitMix64::new(1),
                TotpPolicy::default(),
            ))),
        );
        let imported = fireemu_core_auth::signup_quota::SignupQuotaConfig {
            mode: QuotaMode::Observe,
            default_quota_per_hour: 99,
            ..Default::default()
        };
        registry
            .default_store()
            .lock()
            .unwrap()
            .set_signup_quota_config(imported)
            .expect("imported quota is valid");
        reapply_explicit_auth_quota(&cfg, &registry).expect("explicit quota reapplies");

        let store = registry.default_store();
        let store = store.lock().unwrap();
        assert_eq!(store.signup_quota().config().mode, QuotaMode::Enforce);
        assert_eq!(store.signup_quota().config().default_quota_per_hour, 7);
        assert_eq!(
            store.signup_quota().usage(
                "demo-app",
                "127.0.0.1",
                fireemu_core_types::time::LogicalInstant::UNIX_EPOCH,
            ),
            (0, 0)
        );
    }

    #[test]
    fn explicit_quota_only_preserves_imported_simulation_and_usage() {
        let cfg = crate::config::RuntimeConfig::from_json(&json!({
            "schemaVersion": 1,
            "auth": {"quota": {"signUpQuotaConfig": {
                "quota": "2",
                "startTime": "2030-01-01T00:00:00Z",
                "quotaDuration": "3600s"
            }}}
        }))
        .expect("valid explicit quota settings");
        assert!(cfg.auth_signup_quota_explicit);
        assert!(!cfg.auth_quota_simulation_explicit);

        let imported = SignupQuotaConfig {
            mode: QuotaMode::Enforce,
            algorithm: QuotaAlgorithm::FixedWindowV1,
            default_quota_per_hour: 99,
            max_tracked_buckets: 16,
            temporary: Some(
                TemporaryQuota::new(
                    7,
                    LogicalInstant::UNIX_EPOCH,
                    fireemu_core_types::time::LogicalDuration::from_seconds(60),
                )
                .expect("temporary quota is valid"),
            ),
        };
        let registry = AuthRegistry::new(
            "demo-app",
            Arc::new(Mutex::new(AuthStore::new(
                "demo-app",
                SplitMix64::new(1),
                TotpPolicy::default(),
            ))),
        );
        let store = registry.default_store();
        store
            .lock()
            .unwrap()
            .set_signup_quota_config(imported.clone())
            .expect("imported quota is valid");
        let reservation = store
            .lock()
            .unwrap()
            .reserve_signup(
                AuthPrincipal::EndUser,
                "127.0.0.1",
                LogicalInstant::UNIX_EPOCH,
            )
            .expect("imported quota accepts the first signup");
        store
            .lock()
            .unwrap()
            .commit_signup(reservation, LogicalInstant::UNIX_EPOCH)
            .expect("imported quota commits the first signup");

        reapply_explicit_auth_quota(&cfg, &registry).expect("explicit quota reapplies");

        let store = store.lock().unwrap();
        assert_eq!(store.signup_quota().config().mode, imported.mode);
        assert_eq!(
            store.signup_quota().config().default_quota_per_hour,
            imported.default_quota_per_hour
        );
        assert_eq!(
            store.signup_quota().config().max_tracked_buckets,
            imported.max_tracked_buckets
        );
        assert_eq!(
            store.signup_quota().config().temporary,
            Some(
                TemporaryQuota::new(
                    2,
                    LogicalInstant::parse_rfc3339("2030-01-01T00:00:00Z").unwrap(),
                    fireemu_core_types::time::LogicalDuration::from_seconds(3_600),
                )
                .unwrap()
            )
        );
        assert_eq!(
            store
                .signup_quota()
                .usage("demo-app", "127.0.0.1", LogicalInstant::UNIX_EPOCH,),
            (1, 0)
        );
    }

    #[test]
    fn explicit_quota_simulation_only_preserves_imported_temporary_quota() {
        let cfg = crate::config::RuntimeConfig::from_json(&json!({
            "schemaVersion": 1,
            "auth": {"quotaSimulation": {
                "mode": "enforce",
                "defaultQuotaPerHour": 7,
                "maxTrackedBuckets": 8
            }}
        }))
        .expect("valid explicit quota simulation settings");
        assert!(!cfg.auth_signup_quota_explicit);
        assert!(cfg.auth_quota_simulation_explicit);

        let imported_temporary = TemporaryQuota::new(
            3,
            LogicalInstant::UNIX_EPOCH,
            fireemu_core_types::time::LogicalDuration::from_seconds(60),
        )
        .expect("temporary quota is valid");
        let imported = SignupQuotaConfig {
            mode: QuotaMode::Observe,
            algorithm: QuotaAlgorithm::FixedWindowV1,
            default_quota_per_hour: 99,
            max_tracked_buckets: 16,
            temporary: Some(imported_temporary),
        };
        let registry = AuthRegistry::new(
            "demo-app",
            Arc::new(Mutex::new(AuthStore::new(
                "demo-app",
                SplitMix64::new(1),
                TotpPolicy::default(),
            ))),
        );
        let store = registry.default_store();
        store
            .lock()
            .unwrap()
            .set_signup_quota_config(imported)
            .expect("imported quota is valid");

        reapply_explicit_auth_quota(&cfg, &registry).expect("explicit simulation reapplies");

        let store = store.lock().unwrap();
        assert_eq!(store.signup_quota().config().mode, QuotaMode::Enforce);
        assert_eq!(store.signup_quota().config().default_quota_per_hour, 7);
        assert_eq!(store.signup_quota().config().max_tracked_buckets, 8);
        assert_eq!(
            store.signup_quota().config().temporary,
            Some(imported_temporary)
        );
    }

    #[test]
    fn explicit_null_quota_only_clears_imported_temporary_quota() {
        let cfg = crate::config::RuntimeConfig::from_json(&json!({
            "schemaVersion": 1,
            "auth": {"quota": {"signUpQuotaConfig": null}}
        }))
        .expect("valid explicit quota clear");
        assert!(cfg.auth_signup_quota_explicit);
        assert!(!cfg.auth_quota_simulation_explicit);

        let imported = SignupQuotaConfig {
            mode: QuotaMode::Observe,
            algorithm: QuotaAlgorithm::FixedWindowV1,
            default_quota_per_hour: 99,
            max_tracked_buckets: 16,
            temporary: Some(
                TemporaryQuota::new(
                    3,
                    LogicalInstant::UNIX_EPOCH,
                    fireemu_core_types::time::LogicalDuration::from_seconds(60),
                )
                .expect("temporary quota is valid"),
            ),
        };
        let registry = AuthRegistry::new(
            "demo-app",
            Arc::new(Mutex::new(AuthStore::new(
                "demo-app",
                SplitMix64::new(1),
                TotpPolicy::default(),
            ))),
        );
        let store = registry.default_store();
        store
            .lock()
            .unwrap()
            .set_signup_quota_config(imported.clone())
            .expect("imported quota is valid");

        reapply_explicit_auth_quota(&cfg, &registry).expect("explicit quota clear reapplies");

        let store = store.lock().unwrap();
        assert_eq!(store.signup_quota().config().mode, imported.mode);
        assert_eq!(store.signup_quota().config().default_quota_per_hour, 99);
        assert_eq!(store.signup_quota().config().max_tracked_buckets, 16);
        assert_eq!(store.signup_quota().config().temporary, None);
    }

    #[test]
    fn auth_config_overrides_update_existing_namespace_without_creating_missing_one() {
        let cfg = crate::config::RuntimeConfig::from_json(&json!({
            "schemaVersion": 1,
            "auth": {"configOverrides": [
                {"projectId": "demo-app", "tenantId": "tenant-a", "config": {
                    "client": {"permissions": {
                        "disabledUserSignup": true,
                        "disabledUserDeletion": true
                    }},
                    "improvedEmailPrivacy": false
                }},
                {"projectId": "future-project", "config": {
                    "improvedEmailPrivacy": false
                }}
            ]}
        }))
        .expect("valid namespace overrides");
        let default_store = Arc::new(Mutex::new(AuthStore::new(
            "demo-app",
            SplitMix64::new(4),
            TotpPolicy::default(),
        )));
        let registry = AuthRegistry::new("demo-app", default_store);
        let tenant = registry
            .ensure_tenant("demo-app", "tenant-a")
            .expect("tenant store");

        apply_auth_config_overrides(&cfg, &registry).expect("overrides apply");

        let config = tenant.lock().expect("tenant lock").config();
        assert!(config.disabled_user_signup);
        assert!(config.disabled_user_deletion);
        assert!(!config.enable_improved_email_privacy);
        assert!(registry.store_for("future-project").is_none());
    }

    #[test]
    fn omitted_root_auth_settings_preserve_imported_config_after_startup() {
        let default_store = Arc::new(Mutex::new(AuthStore::new(
            "demo-app",
            SplitMix64::new(4),
            TotpPolicy::default(),
        )));
        default_store.lock().unwrap().set_config(ProjectAuthConfig {
            allow_duplicate_emails: true,
            enable_improved_email_privacy: false,
            disabled_user_signup: true,
            disabled_user_deletion: true,
        });
        let registry = AuthRegistry::new("demo-app", default_store.clone());
        let omitted = crate::config::RuntimeConfig::from_json(&json!({
            "schemaVersion": 1
        }))
        .expect("omitted Auth settings");
        reapply_explicit_auth_config(&omitted, &registry).expect("reapply omitted config");
        assert_eq!(
            default_store.lock().unwrap().config(),
            ProjectAuthConfig {
                allow_duplicate_emails: true,
                enable_improved_email_privacy: false,
                disabled_user_signup: true,
                disabled_user_deletion: true,
            }
        );

        let explicit = crate::config::RuntimeConfig::from_json(&json!({
            "schemaVersion": 1,
            "auth": {
                "signIn": {"allowDuplicateEmails": false},
                "client": {"permissions": {
                    "disabledUserSignup": false,
                    "disabledUserDeletion": false
                }},
                "improvedEmailPrivacy": true
            }
        }))
        .expect("explicit Auth settings");
        reapply_explicit_auth_config(&explicit, &registry).expect("reapply explicit config");
        assert_eq!(
            default_store.lock().unwrap().config(),
            ProjectAuthConfig {
                allow_duplicate_emails: false,
                enable_improved_email_privacy: true,
                disabled_user_signup: false,
                disabled_user_deletion: false,
            }
        );
    }

    #[test]
    fn explicit_blocking_trigger_maps_to_a_non_discovery_selection() {
        let cfg = crate::config::RuntimeConfig::from_json(&json!({
            "schemaVersion": 1,
            "auth": {"blockingFunctions": {
                "triggers": {
                    "beforeCreate": {"function": "checkRegistration", "region": "europe-west1"},
                    "beforeSignIn": null
                }
            }}
        }))
        .expect("valid blocking settings");
        let config = cfg.auth_blocking_functions.expect("blocking settings");
        let triggers = config.triggers.expect("explicit triggers");
        assert!(matches!(
            blocking_auth_selection(triggers.before_create.as_ref()),
            fireemu_core_functions::manifest::BlockingAuthSelection::Explicit { .. }
        ));
        assert!(matches!(
            blocking_auth_selection(triggers.before_sign_in.as_ref()),
            fireemu_core_functions::manifest::BlockingAuthSelection::Disabled
        ));
    }

    /// The bridge starts from the local configuration: no blocking settings keep discovery and
    /// the global forwarding switch; a trigger map is the whole selection, so the email and SMS
    /// events it cannot name are disabled; forwarding restrictions map token by token.
    #[test]
    fn blocking_bridge_settings_follow_the_local_configuration() {
        use fireemu_core_functions::manifest::{
            BlockingAuthSelection, BlockingAuthSelections, BlockingAuthTokenPolicy,
        };
        let settings = |auth: serde_json::Value| {
            blocking_auth_bridge_settings(
                &crate::config::RuntimeConfig::from_json(
                    &json!({"schemaVersion": 1, "auth": auth}),
                )
                .expect("valid blocking settings"),
            )
        };
        assert_eq!(
            settings(json!({})),
            (BlockingAuthSelections::default(), false, None)
        );
        assert_eq!(
            settings(json!({"forwardInboundCredentials": true})),
            (BlockingAuthSelections::default(), true, None)
        );
        let (selections, forward, restrictions) = settings(json!({
            "forwardInboundCredentials": true,
            "blockingFunctions": {
                "triggers": {"beforeCreate": {"function": "checkRegistration"}},
                "forwardInboundCredentials": {"idToken": true, "accessToken": false, "refreshToken": true}
            }
        }));
        assert_eq!(
            selections,
            BlockingAuthSelections {
                before_create: BlockingAuthSelection::Explicit {
                    function: "checkRegistration".to_owned(),
                    region: None,
                },
                before_sign_in: BlockingAuthSelection::Disabled,
                before_send_email: BlockingAuthSelection::Disabled,
                before_send_sms: BlockingAuthSelection::Disabled,
            }
        );
        assert!(forward);
        assert_eq!(
            restrictions,
            Some(BlockingAuthTokenPolicy {
                id_token: true,
                access_token: false,
                refresh_token: true,
            })
        );
        let (selections, _, restrictions) = settings(json!({
            "forwardInboundCredentials": true,
            "blockingFunctions": {"forwardInboundCredentials": {"accessToken": true}}
        }));
        assert_eq!(selections, BlockingAuthSelections::default());
        assert_eq!(
            restrictions,
            Some(BlockingAuthTokenPolicy {
                id_token: false,
                access_token: true,
                refresh_token: false,
            })
        );
    }

    #[test]
    fn function_user_logs_keep_the_official_logging_metadata() {
        let fields = serde_json::Map::from_iter([
            (
                "trace".to_owned(),
                serde_json::json!("projects/demo/traces/abc"),
            ),
            ("metadata".to_owned(), serde_json::json!({"spoofed": true})),
        ]);
        let bundle = build_bundle(&function_log_input(
            "warning",
            "payment delayed",
            Some("settlePayment"),
            true,
            fields,
            123,
        ));

        assert_eq!(bundle["level"], "warning");
        assert_eq!(bundle["message"], "payment delayed");
        assert_eq!(bundle["data"]["metadata"]["emulator"]["name"], "functions");
        assert_eq!(
            bundle["data"]["metadata"]["function"]["name"],
            "settlePayment"
        );
        assert_eq!(bundle["data"]["metadata"]["type"], "USER");
        assert_eq!(bundle["data"]["trace"], "projects/demo/traces/abc");
        assert_eq!(bundle["data"]["metadata"]["user"]["spoofed"], true);
    }

    #[test]
    fn functions_shutdown_waits_for_admitted_source_publication() {
        let barrier = std::sync::Arc::new(fireemu_core_session::barrier::AdmissionBarrier::new());
        let admitted = barrier.admit();
        let (closed_tx, closed_rx) = std::sync::mpsc::channel();
        let closing_barrier = barrier.clone();
        let closer = std::thread::spawn(move || {
            close_functions_source_admission(&closing_barrier, || closed_tx.send(()).unwrap());
        });

        assert!(matches!(
            closed_rx.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Empty)
        ));
        drop(admitted);
        closed_rx.recv().unwrap();
        closer.join().unwrap();
    }

    #[test]
    fn password_policy_overrides_wait_for_namespace_creation() {
        let cfg = crate::config::RuntimeConfig::from_json(&json!({
            "schemaVersion": 1,
            "auth": {
                "passwordPolicyOverrides": [
                    {
                        "projectId": "future-project",
                        "passwordPolicy": {
                            "enforcementState": "ENFORCE",
                            "constraints": {"minLength": 12}
                        }
                    },
                    {
                        "projectId": "demo-app",
                        "tenantId": "tenant-a",
                        "passwordPolicy": {
                            "enforcementState": "ENFORCE",
                            "constraints": {"minLength": 13}
                        }
                    }
                ]
            }
        }))
        .expect("valid password-policy overrides");
        let default_store = Arc::new(Mutex::new(AuthStore::new(
            "demo-app",
            SplitMix64::new(1),
            TotpPolicy::default(),
        )));
        let registry = AuthRegistry::new("demo-app", default_store);

        apply_auth_password_policy_overrides(&cfg, &registry).expect("overrides apply");

        assert!(registry.store_for("future-project").is_none());
        assert!(registry.tenant_store("demo-app", "tenant-a").is_none());

        assert!(registry.register(
            "future-project",
            AuthStore::new("future-project", SplitMix64::new(2), TotpPolicy::default(),),
        ));
        let project = registry.store_for("future-project").expect("project store");
        assert_eq!(
            project
                .lock()
                .expect("project store lock")
                .password_policy()
                .min_length,
            12
        );

        let tenant = registry
            .ensure_tenant("demo-app", "tenant-a")
            .expect("tenant store");
        assert_eq!(
            tenant
                .lock()
                .expect("tenant store lock")
                .password_policy()
                .min_length,
            13
        );
    }

    #[test]
    fn explicit_password_policy_replaces_imported_policy_without_creating_namespaces() {
        let cfg = crate::config::RuntimeConfig::from_json(&json!({
            "schemaVersion": 1,
            "auth": {
                "passwordPolicy": {
                    "enforcementState": "ENFORCE",
                    "constraints": {"minLength": 12}
                },
                "passwordPolicyOverrides": [{
                    "projectId": "demo-app",
                    "tenantId": "tenant-a",
                    "passwordPolicy": {
                        "enforcementState": "ENFORCE",
                        "constraints": {"minLength": 13}
                    }
                }]
            }
        }))
        .expect("valid password-policy configuration");
        let default_store = Arc::new(Mutex::new(AuthStore::new(
            "demo-app",
            SplitMix64::new(3),
            TotpPolicy::default(),
        )));
        let registry = AuthRegistry::new("demo-app", default_store.clone());
        let tenant = registry
            .ensure_tenant("demo-app", "tenant-a")
            .expect("tenant store");

        let imported_policy = |min_length| {
            PasswordPolicy::try_new(
                EnforcementState::Enforce,
                false,
                min_length,
                None,
                false,
                false,
                false,
                false,
                default_allowed_non_alphanumeric(),
            )
            .expect("valid imported policy")
        };

        // Model an import that installed different policies before the explicit configuration
        // layer is applied. The tenant already exists, while an unrelated project does not.
        default_store
            .lock()
            .expect("default store lock")
            .set_password_policy(imported_policy(8));
        tenant
            .lock()
            .expect("tenant store lock")
            .set_password_policy(imported_policy(9));

        reapply_explicit_auth_password_policies(&cfg, &registry)
            .expect("explicit policies reapply");

        assert_eq!(
            default_store
                .lock()
                .expect("default store lock")
                .password_policy()
                .min_length,
            12
        );
        assert_eq!(
            tenant
                .lock()
                .expect("tenant store lock")
                .password_policy()
                .min_length,
            13
        );
        assert!(registry.store_for("unrelated-project").is_none());
        assert!(registry
            .tenant_store("demo-app", "unrelated-tenant")
            .is_none());
    }

    #[test]
    fn strict_names_its_idp_assertion_mode_and_the_emulator_profile_says_nothing() {
        use super::idp_assertion_note_for;
        use crate::config::{CompatibilityProfile, IdpAssertionMode};
        // The development default: the fixture IdP, with the way back to production's checks.
        for configured in [false, true] {
            assert!(
                idp_assertion_note_for(
                    CompatibilityProfile::Strict,
                    IdpAssertionMode::Fixture,
                    configured
                )
                .is_some_and(|note| note.contains("fixture IdP")
                    && note.contains("auth.idpAssertions")
                    && note.contains("productionExact")),
                "{configured}"
            );
        }
        assert!(idp_assertion_note_for(
            CompatibilityProfile::Strict,
            IdpAssertionMode::Signed,
            false
        )
        .is_some_and(|note| note.contains("OIDC refused") && note.contains("auth.idpSigners")));
        assert_eq!(
            idp_assertion_note_for(CompatibilityProfile::Strict, IdpAssertionMode::Signed, true),
            None
        );
        for mode in [IdpAssertionMode::Fixture, IdpAssertionMode::Signed] {
            for configured in [false, true] {
                assert_eq!(
                    idp_assertion_note_for(CompatibilityProfile::Emulator, mode, configured),
                    None
                );
            }
        }
    }

    #[test]
    fn signed_strict_verifies_idp_assertions_even_without_signers_and_the_fixture_is_the_default() {
        use crate::config::{CompatibilityProfile, IdpAssertionMode};
        use fireemu_adapter_http::identity_toolkit::IdpAssertionPolicy;
        // A public 2048-bit modulus; the key it belongs to was discarded.
        let modulus = "0lwNtQWMVy0QqgEvrBmoFqwky_dcMx8CgS-o2rTesEV7QbG4cvNigTcDV7b_u0twRkJdonkMPjbUs0b8NKe_0_UOZ5vE_kILFG4TtPdeZWub8xnqhETc7WifXhEfqcB8xFbRyIxU9V0d_epsuNnQ-Nd7NlnFsH-aaq6f1HKp55_BVNxudwmHwT49P6JhNDDh7FWyoYBBBFtQ0St8dky4MFQTd2swZP4pEA8xGp-q-1mxbn0g9gfbq5voYWtOaDW9a2lsC_S_d6DecsrNWn4YYJ7Qc5xcx4pI70a23zftkVBj_I-Eip2hcvNUEsZJA4LlR4BgDLsNWu3ZWQxe08fOew";
        let issuer = "https://idp.example/oidc/run";
        let signers = json!({issuer: {"keys": [{"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "k", "n": modulus, "e": "AQAB"}]}});
        let signers = signers.as_object().unwrap();
        let signed = IdpAssertionMode::Signed;
        match idp_assertion_policy(CompatibilityProfile::Strict, signed, Some(signers)).unwrap() {
            IdpAssertionPolicy::SignedOidc(trust) => assert!(trust.key(issuer, "k").is_some()),
            IdpAssertionPolicy::Fixture => panic!("signed assertions must be verified"),
        }
        match idp_assertion_policy(CompatibilityProfile::Strict, signed, None).unwrap() {
            IdpAssertionPolicy::SignedOidc(trust) => assert!(!trust.knows(issuer)),
            IdpAssertionPolicy::Fixture => panic!("signed assertions without signers still refuse"),
        }
        assert!(matches!(
            idp_assertion_policy(
                CompatibilityProfile::Strict,
                IdpAssertionMode::Fixture,
                None
            )
            .unwrap(),
            IdpAssertionPolicy::Fixture
        ));
        // The emulator profile never verifies, whatever it is handed: the loader refuses
        // signed assertions there, and the official emulator accepts the fixture.
        for mode in [IdpAssertionMode::Fixture, IdpAssertionMode::Signed] {
            for configured in [None, Some(signers)] {
                assert!(matches!(
                    idp_assertion_policy(CompatibilityProfile::Emulator, mode, configured).unwrap(),
                    IdpAssertionPolicy::Fixture
                ));
            }
        }
    }

    /// Starts the daemon in this process with only the Realtime Database, under `profile`,
    /// sends `request` to the database port and returns the raw HTTP answer. The daemon is
    /// stopped with a SIGTERM to this process, which the daemon's own handler takes.
    #[cfg(unix)]
    fn database_answer_of_a_daemon(profile: &str, request: &str) -> String {
        use std::io::{Read, Write};
        let dir =
            std::env::temp_dir().join(format!("fireemu-daemon-{profile}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let config = dir.join("fireemu.json");
        std::fs::write(
            &config,
            format!(r#"{{"schemaVersion":1,"profile":"{profile}"}}"#),
        )
        .unwrap();
        let ready = dir.join("ready.json");
        let args: Vec<String> = [
            "--no-config-discovery",
            "--config",
            config.to_str().unwrap(),
            "--project",
            "demo-rtdb",
            "--only",
            "database",
            "--database-port",
            "0",
            "--http-port",
            "0",
            "--ui-port",
            "0",
            "--hub-port",
            "0",
            "--log-verbosity",
            "quiet",
            "--ready-file",
            ready.to_str().unwrap(),
        ]
        .map(str::to_owned)
        .to_vec();
        let Ok((options, _)) = crate::parse_options(&args, crate::OptionContext::Start) else {
            panic!("the {profile} daemon options do not parse");
        };
        let daemon = std::thread::spawn(move || super::run(options, None));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let descriptor: serde_json::Value = loop {
            if let Ok(bytes) = std::fs::read(&ready) {
                break serde_json::from_slice(&bytes).unwrap();
            }
            assert!(
                !daemon.is_finished() && std::time::Instant::now() < deadline,
                "the {profile} daemon did not become ready"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        let host = descriptor["environment"]["FIREBASE_DATABASE_EMULATOR_HOST"]
            .as_str()
            .unwrap()
            .to_owned();
        let mut stream = std::net::TcpStream::connect(&host).unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        let stopped = std::process::Command::new("kill")
            .args(["-TERM", &std::process::id().to_string()])
            .status()
            .unwrap();
        assert!(stopped.success());
        let _ = daemon.join().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        answer
    }

    /// The daemon hands its compatibility profile to the Realtime Database: under strict a
    /// malformed percent escape in the path is answered in production's shape (an
    /// octet-stream body indented by four, no CORS header), under the emulator profile in the
    /// official emulator's JSON. Both run in one test because each stops its daemon with a
    /// process-wide SIGTERM.
    #[cfg(unix)]
    #[test]
    fn the_daemon_answers_a_malformed_escape_in_production_shape_only_under_strict() {
        let request =
            "GET /a%zz.json?ns=demo-rtdb HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        let strict = database_answer_of_a_daemon("strict", request).to_ascii_lowercase();
        assert!(strict.starts_with("http/1.1 400"), "{strict}");
        assert!(
            strict.contains("content-type: application/octet-stream"),
            "{strict}"
        );
        assert!(!strict.contains("access-control-allow-origin"), "{strict}");
        assert!(
            strict.ends_with("\r\n\r\n{\n    \"error\" : \"bad request.\"\n}\n"),
            "{strict}"
        );
        let emulator = database_answer_of_a_daemon("emulator", request).to_ascii_lowercase();
        assert!(emulator.starts_with("http/1.1 400"), "{emulator}");
        assert!(
            emulator.contains("content-type: application/json; charset=utf-8"),
            "{emulator}"
        );
        assert!(
            emulator.contains("access-control-allow-origin: *"),
            "{emulator}"
        );
        assert!(
            emulator.ends_with("\r\n\r\n{\n  \"error\" : \"bad request\"\n}\n"),
            "{emulator}"
        );
    }

    #[test]
    fn missing_indexes_output_requires_an_explicit_path_for_a_named_database() {
        let default = "projects/demo/databases/(default)";
        let named = "projects/demo/databases/other";
        for (databases, implicit, explicit) in [
            (vec![], true, true),
            (vec![default], true, true),
            (vec![named], false, true),
            (vec![default, named], false, false),
            (
                vec![default, "projects/demo2/databases/(default)"],
                false,
                false,
            ),
        ] {
            let databases = databases.into_iter().collect();
            assert_eq!(
                super::missing_indexes_output_matches(&databases, false),
                implicit
            );
            assert_eq!(
                super::missing_indexes_output_matches(&databases, true),
                explicit
            );
        }
    }

    #[test]
    fn merge_missing_indexes_file_preserves_existing_and_deduplicates() {
        let dir =
            std::env::temp_dir().join(format!("fireemu-merge-indexes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("firestore.indexes.json");
        std::fs::write(
            &path,
            r#"{
  "indexes": [
    {
      "collectionGroup": "orders",
      "queryScope": "COLLECTION",
      "fields": [
        { "fieldPath": "status", "order": "ASCENDING" },
        { "fieldPath": "createdAt", "order": "DESCENDING" }
      ]
    }
  ],
  "fieldOverrides": [
    { "collectionGroup": "logs", "fieldPath": "ttl", "ttl": true, "indexes": [] }
  ]
}
"#,
        )
        .unwrap();
        let duplicate = serde_json::json!({
            "collectionGroup": "orders",
            "queryScope": "COLLECTION",
            "fields": [
                { "fieldPath": "status", "order": "ASCENDING" },
                { "fieldPath": "createdAt", "order": "DESCENDING" }
            ]
        })
        .to_string();
        let fresh = serde_json::json!({
            "collectionGroup": "orders",
            "queryScope": "COLLECTION",
            "fields": [
                { "fieldPath": "userId", "order": "ASCENDING" },
                { "fieldPath": "total", "order": "DESCENDING" }
            ]
        })
        .to_string();
        let reports = vec![
            fireemu_adapter_grpc::gateway::MissingIndexReport {
                database: "projects/demo/databases/(default)".to_owned(),
                fragment: duplicate,
                message: "missing".to_owned(),
            },
            fireemu_adapter_grpc::gateway::MissingIndexReport {
                database: "projects/demo/databases/(default)".to_owned(),
                fragment: fresh.clone(),
                message: "missing".to_owned(),
            },
            fireemu_adapter_grpc::gateway::MissingIndexReport {
                database: "projects/demo/databases/(default)".to_owned(),
                fragment: fresh,
                message: "missing".to_owned(),
            },
        ];
        let added = super::merge_missing_indexes_file(&path, &reports).unwrap();
        assert_eq!(added, 1);
        let raw_written = std::fs::read_to_string(&path).unwrap();
        let idx_pos = raw_written.find("\"indexes\"").unwrap();
        let fo_pos = raw_written.find("\"fieldOverrides\"").unwrap();
        assert!(
            idx_pos < fo_pos,
            "indexes must be serialized before fieldOverrides:\n{raw_written}"
        );
        let cg_pos = raw_written.find("\"collectionGroup\"").unwrap();
        let qs_pos = raw_written.find("\"queryScope\"").unwrap();
        let fields_pos = raw_written.find("\"fields\"").unwrap();
        assert!(
            cg_pos < qs_pos && qs_pos < fields_pos,
            "composite index keys must follow collectionGroup -> queryScope -> fields:\n{raw_written}"
        );
        // Exact formatting & field-level key order checks (kills indentation, duplicate-key, and field-order mutants).
        assert!(
            raw_written.starts_with("{\n  \"indexes\": [\n    {\n"),
            "unexpected top-level indentation:\n{raw_written}"
        );
        assert!(
            raw_written.contains("    {\n      \"collectionGroup\": \"orders\",\n      \"queryScope\": \"COLLECTION\",\n      \"fields\": [\n        {\n          \"fieldPath\": \"userId\",\n          \"order\": \"ASCENDING\"\n        },"),
            "unexpected pretty formatting or field key order:\n{raw_written}"
        );
        assert_eq!(
            raw_written.matches("\"collectionGroup\"").count(),
            3,
            "keys must not be duplicated:\n{raw_written}"
        );
        let written: serde_json::Value = serde_json::from_str(&raw_written).unwrap();
        assert_eq!(written["indexes"].as_array().unwrap().len(), 2);
        assert_eq!(written["fieldOverrides"].as_array().unwrap().len(), 1);

        // Single-field COLLECTION_GROUP exemption routes to fieldOverrides and deduplicates/merges.
        let cg_override = r#"{"collectionGroup":"comments","fieldPath":"authorUid","indexes":[{"queryScope":"COLLECTION_GROUP","order":"ASCENDING"}]}"#;
        let cg_override_desc = r#"{"collectionGroup":"comments","fieldPath":"authorUid","indexes":[{"queryScope":"COLLECTION_GROUP","order":"DESCENDING"}]}"#;
        let override_reports = vec![
            fireemu_adapter_grpc::gateway::MissingIndexReport {
                database: "projects/demo/databases/(default)".to_owned(),
                fragment: cg_override.to_owned(),
                message: "exemption".to_owned(),
            },
            fireemu_adapter_grpc::gateway::MissingIndexReport {
                database: "projects/demo/databases/(default)".to_owned(),
                fragment: cg_override_desc.to_owned(),
                message: "exemption".to_owned(),
            },
            fireemu_adapter_grpc::gateway::MissingIndexReport {
                database: "projects/demo/databases/(default)".to_owned(),
                fragment: cg_override.to_owned(),
                message: "exemption".to_owned(),
            },
        ];
        let added_overrides = super::merge_missing_indexes_file(&path, &override_reports).unwrap();
        assert_eq!(added_overrides, 2);
        let written2: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(written2["indexes"].as_array().unwrap().len(), 2);
        assert_eq!(written2["fieldOverrides"].as_array().unwrap().len(), 2);
        let merged = written2["fieldOverrides"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["collectionGroup"] == "comments" && e["fieldPath"] == "authorUid")
            .expect("merged comments.authorUid override");
        assert_eq!(merged["indexes"].as_array().unwrap().len(), 2);
        assert_eq!(
            super::merge_missing_indexes_file(&path, &reports).unwrap(),
            0
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
