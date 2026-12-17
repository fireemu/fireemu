//! The Emulator UI listener (`--ui-port`, default 4000): the embedded app and its API.

use std::sync::Arc;

use fireemu_adapter_functions::runtime::FunctionsRuntime;
use fireemu_adapter_grpc::local::LocalBackend;
use fireemu_adapter_grpc::rest::RestState;
use fireemu_adapter_http::control::ControlState;
use fireemu_adapter_http::identity_toolkit::AuthState;
use fireemu_adapter_http::storage::StorageState;
use fireemu_adapter_ui::{
    AppCheckInfo, CodebaseInfo, HostingInfo, HostsInfo, RuntimeInfo, UiState,
};

use crate::config::{AppCheckService, RuntimeConfig, Selection};

/// The outcome of binding the UI listener.
pub enum Ui {
    /// Bound; serve it.
    Bound(tokio::net::TcpListener),
    /// `--ui-port 0` or `emulators.ui.enabled: false`.
    Disabled,
    /// The default port is busy: the UI is off, with the note to print after the banner.
    Unavailable(String),
}

/// Binds the UI listener on `cfg.ui_addr`. Without an explicit UI address or port the default
/// port is tried and a busy port only disables the UI; an explicit address that cannot be bound
/// is an error.
pub async fn bind(cfg: &RuntimeConfig, avoid: &[u16]) -> Result<Ui, String> {
    bind_with(cfg, avoid, crate::kernel_pick).await
}

/// Filters resolved socket addresses to loopback only, preventing a hostname such as
/// `localhost` from binding a non-loopback interface via host resolver overrides.
pub(crate) fn filter_loopback_addrs(
    addr: &str,
    resolved: impl IntoIterator<Item = std::net::SocketAddr>,
) -> Result<Vec<std::net::SocketAddr>, String> {
    let loopback: Vec<std::net::SocketAddr> = resolved
        .into_iter()
        .filter(|sa| sa.ip().is_loopback())
        .collect();
    if loopback.is_empty() {
        return Err(format!(
            "bind {addr}: resolved to no loopback address; UI stays on loopback only"
        ));
    }
    Ok(loopback)
}

async fn resolve_loopback_addrs(addr: &str) -> Result<Vec<std::net::SocketAddr>, String> {
    let resolved = tokio::net::lookup_host(addr)
        .await
        .map_err(|e| format!("bind {addr}: {e}"))?;
    filter_loopback_addrs(addr, resolved)
}

pub(crate) async fn bind_with(
    cfg: &RuntimeConfig,
    avoid: &[u16],
    pick: crate::EphemeralPick,
) -> Result<Ui, String> {
    if !cfg.ui_enabled {
        return Ok(Ui::Disabled);
    }
    if cfg.ui_auto_port {
        let loopback = resolve_loopback_addrs(&cfg.ui_addr).await?;
        let mut last_err = None;
        for target in loopback {
            match crate::bind_ephemeral_avoiding(&target.to_string(), avoid, pick) {
                Ok(listener) => return Ok(Ui::Bound(listener)),
                Err(e) => last_err = Some(e),
            }
        }
        return Err(
            last_err.unwrap_or_else(|| format!("bind {}: no loopback address", cfg.ui_addr))
        );
    }
    let port = cfg
        .ui_addr
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok());
    if port == Some(0) {
        return Ok(Ui::Disabled);
    }
    let loopback = match resolve_loopback_addrs(&cfg.ui_addr).await {
        Ok(addrs) => addrs,
        Err(e) if cfg.ui_addr_explicit => return Err(e),
        Err(e) => {
            return Ok(Ui::Unavailable(format!(
                "  ui:               disabled ({e}; choose one with --ui-port <n>)"
            )));
        }
    };
    match tokio::net::TcpListener::bind(&loopback[..]).await {
        Ok(listener) => Ok(Ui::Bound(listener)),
        Err(e) if cfg.ui_addr_explicit => Err(format!("bind {}: {e}", cfg.ui_addr)),
        Err(e) => Ok(Ui::Unavailable(format!(
            "  ui:               disabled (cannot bind {}: {e}; choose one with --ui-port <n>)",
            cfg.ui_addr
        ))),
    }
}

/// Everything the UI state is built from.
pub struct Parts<'a> {
    /// Runtime configuration.
    pub cfg: &'a RuntimeConfig,
    /// The selected services (`--only`): a configured baseline mode only applies while both
    /// App Check and the product itself are selected, so the page shows what the runtime is
    /// actually doing rather than what the file asked for.
    pub only: &'a Selection,
    /// The control token browser pages must present.
    pub control_token: String,
    /// Firestore REST layer.
    pub rest: Arc<RestState>,
    /// Firestore backend.
    pub backend: Arc<LocalBackend>,
    /// Identity Toolkit.
    pub auth: Arc<AuthState>,
    /// Storage.
    pub storage: Arc<StorageState>,
    /// The actual RTDB listener and trusted instance ownership, when enabled.
    pub database: Option<fireemu_adapter_ui::database::DatabaseEndpoint>,
    /// The actual Pub/Sub listener, when enabled.
    pub pubsub: Option<fireemu_adapter_ui::pubsub::PubSubEndpoint>,
    /// Shared Remote Config template stores.
    pub remote_config: Option<Arc<fireemu_adapter_http::remote_config::RemoteConfigStores>>,
    /// Control API.
    pub control: Arc<ControlState>,
    /// Functions runtime, when configured.
    pub functions: Option<Arc<FunctionsRuntime>>,
    /// The served Hosting site, when Hosting runs.
    pub hosting: Option<HostingInfo>,
    /// App Check, when enabled: the UI fronts its privileged debug-token management.
    pub app_check: Option<Arc<fireemu_adapter_http::app_check::AppCheckState>>,
    /// Bound addresses: Firestore (when enabled), HTTP (Auth + control), Storage (when enabled),
    /// Functions (when enabled), UI.
    pub addrs: (
        Option<std::net::SocketAddr>,
        std::net::SocketAddr,
        Option<std::net::SocketAddr>,
        Option<std::net::SocketAddr>,
        std::net::SocketAddr,
    ),
}

/// The shared UI state.
pub fn state(parts: Parts<'_>) -> Arc<UiState> {
    let (firestore, http, storage, functions, ui) = parts.addrs;
    let storage_default_bucket = match parts.cfg.storage_default_bucket {
        fireemu_adapter_http::storage::DefaultBuckets::Both => "both",
        fireemu_adapter_http::storage::DefaultBuckets::AppspotCom => "appspot.com",
        fireemu_adapter_http::storage::DefaultBuckets::FirebaseStorageApp => "firebasestorage.app",
    }
    .to_owned();
    let firestore_missing_indexes_mode = match parts.cfg.index_policy() {
        fireemu_core_firestore::index::IndexValidationPolicy::Emulator => "assume",
        fireemu_core_firestore::index::IndexValidationPolicy::Production => "refuse",
        fireemu_core_firestore::index::IndexValidationPolicy::ProductionReport => "report",
    }
    .to_owned();
    let firestore_indexes_file = parts
        .cfg
        .firestore_databases
        .get(fireemu_core_types::ids::DatabaseId::DEFAULT)
        .and_then(|files| files.indexes.as_deref())
        .or(parts.cfg.index_file.as_deref())
        .map(str::to_owned);
    let app_check_info = parts.app_check.as_ref().map(|_| AppCheckInfo {
        modes: [
            ("auth", AppCheckService::Auth),
            ("firestore", AppCheckService::Firestore),
            ("storage", AppCheckService::Storage),
        ]
        .into_iter()
        .map(|(name, service)| {
            (
                name.to_owned(),
                parts
                    .only
                    .app_check_mode(&parts.cfg.app_check, service)
                    .as_config_str()
                    .to_owned(),
            )
        })
        .collect(),
    });
    let pubsub_addr = parts.pubsub.as_ref().map(|p| p.address.to_string());
    let database_addr = parts.database.as_ref().map(|d| d.address.to_string());
    Arc::new(UiState {
        database: parts.database,
        pubsub: parts.pubsub,
        remote_config: parts.remote_config,
        stream_limiter: Arc::new(fireemu_adapter_ui::sse::StreamLimiter::default()),
        control_token: parts.control_token,
        info: RuntimeInfo {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            project: parts.cfg.auth_project.clone(),
            edition: parts.cfg.edition.as_config_str().to_owned(),
            firestore_addr: firestore.map(|a| a.to_string()),
            http_addr: http.to_string(),
            auth_enabled: parts.only.auth,
            storage_addr: storage.map(|a| a.to_string()),
            storage_default_bucket,
            firestore_missing_indexes_mode,
            firestore_indexes_file,
            pubsub_addr,
            database_addr,
            functions_addr: functions.map(|a| a.to_string()),
            functions_source: parts.cfg.functions_source.clone(),
            ui_addr: ui.to_string(),
            rules_enforced: parts.cfg.rules_enforced,
            clock_pinned: parts.cfg.clock_start_pinned,
            clock_frozen: parts.cfg.clock_frozen(),
            functions_clock_date: if parts.cfg.functions_clock.date_virtual {
                "virtual".to_owned()
            } else {
                "real".to_owned()
            },
            hosts: hosts_info(parts.cfg),
            hosting: parts.hosting,
            codebases: codebases_info(parts.cfg),
            app_check: app_check_info,
        },
        rest: parts.rest,
        backend: parts.backend,
        auth: parts.auth,
        storage: parts.storage,
        control: parts.control,
        functions: parts.functions,
        app_check: parts.app_check,
    })
}

/// The `Host` names the product listeners answer, as configured and by default.
fn hosts_info(cfg: &RuntimeConfig) -> HostsInfo {
    HostsInfo {
        allowed: cfg.allowed_host_entries(),
        allow_non_loopback_hosts: cfg.allow_non_loopback_hosts,
        default_names: fireemu_core_session::host_guard::default_names()
            .iter()
            .map(|name| (*name).to_owned())
            .collect(),
        default_suffixes: fireemu_core_session::host_guard::default_suffixes()
            .iter()
            .map(|suffix| (*suffix).to_owned())
            .collect(),
    }
}

/// The loader of each codebase this run loads, as the launcher chose it.
fn codebases_info(cfg: &RuntimeConfig) -> Vec<CodebaseInfo> {
    cfg.functions_to_load()
        .iter()
        .map(|codebase| CodebaseInfo {
            name: codebase.codebase.clone(),
            language: match crate::python_functions::codebase_language(codebase) {
                crate::config::RuntimeLanguage::Node => "node",
                crate::config::RuntimeLanguage::Python => "python",
            }
            .to_owned(),
            declared: codebase.runtime.clone(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{codebases_info, hosts_info};
    use crate::config::{FunctionsCodebase, RuntimeConfig};
    use fireemu_core_session::host_guard::AllowedHost;

    fn codebase(name: &str, source: &str, runtime: Option<&str>) -> FunctionsCodebase {
        FunctionsCodebase {
            codebase: name.to_owned(),
            source: source.to_owned(),
            runtime: runtime.map(str::to_owned),
            ignore: Vec::new(),
        }
    }

    #[test]
    fn each_loaded_codebase_reports_the_loader_the_launcher_picks_in_load_order() {
        let scratch =
            std::env::temp_dir().join(format!("fireemu-ui-codebases-{}", std::process::id()));
        let python_only = scratch.join("python-only");
        let both = scratch.join("both");
        std::fs::create_dir_all(&python_only).unwrap();
        std::fs::create_dir_all(&both).unwrap();
        std::fs::write(python_only.join("requirements.txt"), "firebase-functions\n").unwrap();
        std::fs::write(both.join("requirements.txt"), "firebase-functions\n").unwrap();
        std::fs::write(both.join("package.json"), "{}").unwrap();
        let cfg = RuntimeConfig {
            functions_loaded: vec![
                codebase("declared-py", "/nonexistent/a", Some("python312")),
                codebase("declared-js", "/nonexistent/b", Some("nodejs22")),
                codebase("sniffed-py", python_only.to_str().unwrap(), None),
                codebase("sniffed-js", both.to_str().unwrap(), None),
                codebase("bare", "/nonexistent/c", None),
            ],
            ..RuntimeConfig::default()
        };
        let seen: Vec<(String, String, Option<String>)> = codebases_info(&cfg)
            .into_iter()
            .map(|c| (c.name, c.language, c.declared))
            .collect();
        let _ = std::fs::remove_dir_all(&scratch);
        let expected = |name: &str, language: &str, declared: Option<&str>| {
            (
                name.to_owned(),
                language.to_owned(),
                declared.map(str::to_owned),
            )
        };
        assert_eq!(
            seen,
            vec![
                expected("declared-py", "python", Some("python312")),
                expected("declared-js", "node", Some("nodejs22")),
                expected("sniffed-py", "python", None),
                expected("sniffed-js", "node", None),
                expected("bare", "node", None),
            ]
        );
    }

    #[test]
    fn the_host_names_are_the_configured_entries_the_flag_and_the_guards_defaults() {
        let cfg = RuntimeConfig {
            allowed_hosts: vec![
                AllowedHost::parse("CI.example").unwrap(),
                AllowedHost::parse(".svc.cluster.local").unwrap(),
            ],
            allow_non_loopback_hosts: true,
            ..RuntimeConfig::default()
        };
        let info = hosts_info(&cfg);
        assert_eq!(info.allowed, ["ci.example", ".svc.cluster.local"]);
        assert!(info.allow_non_loopback_hosts);
        assert!(info.default_names.iter().any(|n| n == "localhost"));
        assert!(info.default_suffixes.iter().any(|s| s == ".internal"));
        let plain = hosts_info(&RuntimeConfig::default());
        assert!(plain.allowed.is_empty() && !plain.allow_non_loopback_hosts);
    }
}
