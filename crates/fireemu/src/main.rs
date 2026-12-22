//! `fireemu` command-line entry point.
#![cfg_attr(not(test), deny(clippy::print_stdout))]
//!
//! ```text
//! fireemu init [options]
//! fireemu up | emulators:start   [options]
//! fireemu exec | emulators:exec  [options] "shell script"
//! fireemu exec | emulators:exec  [options] -- <command...>
//! fireemu emulators:export <dir> [options]
//! fireemu doctor
//! fireemu capabilities
//! fireemu --help | -h | help [command]
//! fireemu <command> --help | -h
//!
//! options: [--config <file>] [--firebase-json firebase.json] [--project <id|alias>]
//!          [--only auth,firestore,storage,functions,pubsub,appcheck]
//!          [--firestore-port 8080] [--http-port 9099] [--storage-port 9199]
//!          [--functions-port 5001] [--functions <dir>] [--ui-port 4000] [--hub-port 4400]
//!          [--inspect-functions [port]] [--log-verbosity quiet|silent|info|debug]
//!          [--import <dir>] [--export-on-exit [dir]]
//! ```
//!
//! `up` serves the Firestore v1 gRPC API (local execution behind the strict gateway), the
//! Identity Toolkit REST subset, the control API and the Emulator Hub on loopback until
//! Ctrl-C. `exec` is the `firebase emulators:exec` equivalent: it serves the same, runs the
//! command with the emulator host variables once every listener is bound, stops everything
//! when the command exits and exits with its status (SIGINT / SIGTERM are forwarded to the
//! command).
//!
//! `--help` is answered before a command parses anything (see the `help` module); for `exec`
//! it only counts before `--`, so `fireemu exec -- cmd --help` runs `cmd --help`.
//!
//! `emulators:start`, `emulators:exec` and `emulators:export` are the official command
//! spellings; the first two are exact aliases of `up` and `exec`.
//!
//! # Exit codes
//!
//! | code | meaning |
//! | --- | --- |
//! | 0 | `exec`'s command succeeded, or `up` shut down on a signal |
//! | the command's own | `exec`'s command exited with it |
//! | `128 + signal` | `exec`'s command was ended by a signal |
//! | 1 | startup failed, the configuration was refused, or a requested feature is not supported yet; the command never ran |
//! | 2 | usage: an unknown argument, a missing value or a malformed `--only` |

mod config;
mod config_discovery;
mod config_shape;
mod control;
mod daemon;
mod database_rules;
mod doctor;
mod functions;
mod help;
mod hosting;
mod hub;
mod import_export;
mod init;
mod managed_storage;
mod plan;
mod python_functions;
mod readiness;
mod resources;
mod session_rsa_cache;
mod sessions;
mod snapshots;
mod term;
mod ui;

use crate::term::{errln, outln};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex, RwLock};

use fireemu_adapter_grpc::local::LocalBackend;
use fireemu_core_auth::store::AuthStore;
use fireemu_core_rules::runtime::{LoadedRules, RulesCompilationCache, RulesetSlot};
use fireemu_core_session::clock::VirtualClock;
use fireemu_core_types::time::LogicalInstant;
#[cfg(windows)]
use process_wrap::tokio::{JobObject, KillOnDrop, TokioChildWrapper, TokioCommandWrap};

use crate::config::{RuntimeConfig, Selection};

const OPTIONS_USAGE: &str = "[--config <file>] [--firebase-json <file>] [--no-config-discovery] [--project <id|alias>] [--only auth,firestore,storage,functions,eventarc,tasks,pubsub,database,hosting,appcheck] [--firestore-port <n>] [--http-port <n>] [--storage-port <n>] [--functions-port <n>] [--hosting-port <n>] [--eventarc-port <n>] [--tasks-port <n>] [--pubsub-port <n>] [--database-port <n>] [--functions <dir>] [--ui-port <n|auto>] [--hub-port <n|auto>] [--logging-port <n>] [--inspect-functions [port]] [--log-verbosity quiet|silent|info|debug] [--import <dir>] [--export-on-exit [dir]] [--ready-file <file>]";

fn usage() -> ExitCode {
    eprintln!("usage: fireemu init [--profile strict|emulator] [--firebase-json <file>] [--interactive|--yes|--no-interactive] [--force]\n       fireemu up|emulators:start {OPTIONS_USAGE}\n       fireemu exec|emulators:exec {OPTIONS_USAGE} [--ui] \"shell script\"\n       fireemu exec|emulators:exec {OPTIONS_USAGE} [--ui] -- <command...>\n       fireemu emulators:export <dir> [--project <id>] [--force]\n       fireemu doctor\n       fireemu capabilities\n       fireemu --version\n       fireemu --help | fireemu help <command>\n\nrun `fireemu --help` for the commands, or `fireemu <command> --help` for the options of one");
    ExitCode::from(2)
}

struct DiagnosticPath<'a>(&'a Path);

impl std::fmt::Display for DiagnosticPath<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write_diagnostic_text(formatter, &self.0.to_string_lossy())
    }
}

const fn diagnostic_path(path: &Path) -> DiagnosticPath<'_> {
    DiagnosticPath(path)
}

struct DiagnosticText<'a>(&'a str);

impl std::fmt::Display for DiagnosticText<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write_diagnostic_text(formatter, self.0)
    }
}

const fn diagnostic_text(text: &str) -> DiagnosticText<'_> {
    DiagnosticText(text)
}

fn write_diagnostic_text(formatter: &mut std::fmt::Formatter<'_>, text: &str) -> std::fmt::Result {
    for character in text.chars() {
        if character.is_control()
            || matches!(
                character,
                '\u{ad}'
                    | '\u{600}'..='\u{605}'
                    | '\u{61c}'
                    | '\u{6dd}'
                    | '\u{70f}'
                    | '\u{890}'..='\u{891}'
                    | '\u{8e2}'
                    | '\u{180e}'
                    | '\u{200b}'..='\u{200f}'
                    | '\u{202a}'..='\u{202e}'
                    | '\u{2060}'..='\u{2064}'
                    | '\u{2066}'..='\u{206f}'
                    | '\u{feff}'
                    | '\u{fff9}'..='\u{fffb}'
                    | '\u{110bd}'
                    | '\u{110cd}'
                    | '\u{13430}'..='\u{1343f}'
                    | '\u{1bca0}'..='\u{1bca3}'
                    | '\u{1d173}'..='\u{1d17a}'
                    | '\u{e0001}'
                    | '\u{e0020}'..='\u{e007f}'
            )
        {
            for escaped in character.escape_debug() {
                write!(formatter, "{escaped}")?;
            }
        } else {
            write!(formatter, "{character}")?;
        }
    }
    Ok(())
}

/// A command-line or configuration failure and the exit code it produces: 2 for usage, 1 for
/// a configuration the daemon refuses or a feature it does not support yet. Both are decided
/// before anything binds, so neither can leave a partially started suite behind.
struct CliError {
    /// Process exit code.
    code: u8,
    /// The message printed after `error: `.
    message: String,
}

impl CliError {
    /// A usage failure (exit code 2).
    fn usage(message: impl Into<String>) -> Self {
        Self {
            code: 2,
            message: message.into(),
        }
    }

    /// A configuration or unsupported-feature failure (exit code 1).
    fn refused(message: impl Into<String>) -> Self {
        Self {
            code: 1,
            message: message.into(),
        }
    }
}

impl From<config::ConfigError> for CliError {
    fn from(e: config::ConfigError) -> Self {
        Self::refused(e.0)
    }
}

/// `--log-verbosity`, in the official spelling (case-insensitive).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
enum Verbosity {
    /// Errors only: the banner, the notices and the readiness lines are suppressed.
    Quiet,
    /// The default: the banner, the notices and the readiness lines.
    #[default]
    Info,
    /// Everything `info` prints plus the resolved configuration.
    Debug,
}

impl Verbosity {
    fn parse(text: &str) -> Option<Self> {
        match text.to_ascii_lowercase().as_str() {
            "quiet" | "silent" => Some(Self::Quiet),
            "info" => Some(Self::Info),
            "debug" => Some(Self::Debug),
            _ => None,
        }
    }
}

struct RedactedRuntimeConfig<'a>(&'a RuntimeConfig);

impl std::fmt::Debug for RedactedRuntimeConfig<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let config = self.0;
        formatter
            .debug_struct("RuntimeConfig")
            .field("profile", &config.profile)
            .field("production_exact", &config.production_exact)
            .field("edition", &config.edition)
            .field("api_mode", &config.api_mode)
            .field("index_policy", &config.index_policy())
            .field("enforce_limits", &config.enforce_limits)
            .field("token_acceptance", &config.token_acceptance)
            .field("require_demo_prefix", &config.require_demo_prefix)
            .field("clock_start_pinned", &config.clock_start_pinned)
            .field("seed", &"[redacted]")
            .field("auth_project", &"[redacted]")
            .field("id_token_signing", &config.id_token_signing)
            .field("rules_enforced", &config.rules_enforced)
            .field("app_check_enabled", &config.app_check.enabled)
            .field("app_check_apps", &config.app_check.apps.len())
            .field("functions_codebases", &config.functions_codebases.len())
            .finish()
    }
}

/// What `exec` runs once the services are up.
struct ExecPlan {
    /// Direct argv or the official CLI's positional shell script.
    command: ExecCommand,
}

enum ExecCommand {
    /// The fireemu extension that preserves an exact program and argv.
    Argv(Vec<String>),
    /// The official `emulators:exec <script>` form.
    Shell(String),
}

/// Everything the option parser produced.
struct Options {
    /// Effective daemon configuration.
    cfg: RuntimeConfig,
    /// Selected services.
    only: Selection,
    /// `--log-verbosity`.
    verbosity: Verbosity,
    /// The export directory to import at start (`--import`).
    import: Option<PathBuf>,
    /// The export directory to write at exit (`--export-on-exit`).
    export_on_exit: Option<PathBuf>,
    /// Target `firestore.indexes.json` file to merge discovered missing indexes into at exit
    /// (`exec --write-missing-indexes [file]`).
    write_missing_indexes: Option<MissingIndexesOutput>,
    /// Private endpoint descriptor for a supervised test world.
    ready_file: Option<PathBuf>,
    seed_command: Option<String>,
    seed_ready_file: Option<PathBuf>,
    owner_stdin: bool,
    /// Which configuration files were loaded, for the start banner.
    config_origin: String,
    /// `--plan` (and `--json`): print what the run would do instead of starting it.
    plan: Option<plan::PlanFormat>,
    /// What to do about inherited emulator variables of services this run does not start.
    inherited_env: plan::InheritedEnvPolicy,
    /// What the resolution decided and where each part came from, for `--plan`.
    facts: plan::Facts,
}

const DEFAULT_MAX_RUNTIME_WORKERS: usize = 4;
const DEFAULT_MAX_BLOCKING_THREADS: usize = 64;
const MAX_RUNTIME_WORKERS: usize = 64;
const MAX_BLOCKING_THREADS: usize = 512;

fn runtime_thread_counts(
    available: usize,
    worker_override: Option<&str>,
    blocking_override: Option<&str>,
) -> Result<(usize, usize), String> {
    let parse = |name: &str, value: &str, maximum: usize| {
        value
            .parse::<usize>()
            .ok()
            .filter(|count| (1..=maximum).contains(count))
            .ok_or_else(|| format!("{name} must be an integer from 1 through {maximum}"))
    };
    let workers = match worker_override {
        Some(value) => parse("FIREEMU_WORKER_THREADS", value, MAX_RUNTIME_WORKERS)?,
        None => available.clamp(1, DEFAULT_MAX_RUNTIME_WORKERS),
    };
    let blocking = match blocking_override {
        Some(value) => parse("FIREEMU_MAX_BLOCKING_THREADS", value, MAX_BLOCKING_THREADS)?,
        None => DEFAULT_MAX_BLOCKING_THREADS,
    };
    Ok((workers, blocking))
}

#[allow(clippy::too_many_lines)]
fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // A plan and JSON are read by tools: nothing this process prints, diagnostics included, is
    // coloured (the arguments after `--` belong to the command `exec` runs).
    if args
        .iter()
        .take_while(|argument| argument.as_str() != "--")
        .any(|argument| matches!(argument.as_str(), "--plan" | "--json"))
    {
        term::disable();
    }
    if let Some(code) = help_command(&args) {
        return code;
    }
    let command = args.first().map_or("", String::as_str);
    match args.first().map(String::as_str) {
        // Version is answered before anything else so tooling that records which build it
        // drove (benchmarks, packaging) never has to start a daemon to find out.
        Some("--version" | "-V" | "version") if args.len() == 1 => {
            term::write_stdout_line(&format!("fireemu {}", env!("CARGO_PKG_VERSION")));
            ExitCode::SUCCESS
        }
        Some("--version" | "-V" | "version") => fail(&CliError::usage("usage: fireemu --version")),
        Some("init") => match init::run(&args[1..]) {
            Ok(path) => {
                term::write_stdout_line(&format!("created {}", diagnostic_path(&path)));
                let configuration = if path.with_file_name("fireemu.json").is_file() {
                    "fireemu.json"
                } else {
                    "fireemu.toml"
                };
                term::write_stdout_line(&format!(
                    "next: fireemu up ({configuration} in this directory is loaded automatically)"
                ));
                ExitCode::SUCCESS
            }
            Err(e) => fail_for(command, &e),
        },
        Some("config") => match config_command(&args[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => fail_for(command, &e),
        },
        Some("__test-world-config") => match test_world_config_command(&args[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => fail_for(command, &e),
        },
        Some("up" | "emulators:start") => match parse_options(&args[1..], OptionContext::Start) {
            Ok((options, None)) => run_or_plan(options, None, "up"),
            Ok((_, Some(_))) => unreachable!("start does not accept a positional argument"),
            Err(e) => fail_for(command, &e),
        },
        #[cfg(windows)]
        Some("__test-world-command") => supervise_world_command(&args[1..]),
        Some("exec" | "emulators:exec") => {
            let before_sep = args[1..]
                .iter()
                .position(|a| a == "--")
                .map_or(&args[1..], |idx| &args[1..=idx]);
            if before_sep.iter().any(|a| a == "--attach") {
                exec_attach_command(&args[1..])
            } else {
                match parse_exec(&args[1..]) {
                    Ok((options, exec)) => run_or_plan(options, Some(exec), "exec"),
                    Err(e) => fail_for(command, &e),
                }
            }
        }
        Some("env") => match env_command(&args[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => fail_for(command, &e),
        },
        Some("clock") => match clock_command(&args[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => fail_for(command, &e),
        },
        Some("ctl") => match ctl_command(&args[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => fail_for(command, &e),
        },
        Some("emulators:export") => match export_command(&args[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => fail_for(command, &e),
        },
        Some("doctor") => match args.get(1).map(String::as_str) {
            None => doctor::run(),
            Some("--export-dir") => match args.get(2) {
                Some(path) if args.len() == 3 => doctor::run_export_dir(Path::new(path)),
                _ => fail(&doctor_usage()),
            },
            Some("--connect") => match args.get(2) {
                Some(url) if args.len() == 3 => doctor::run_connect(url),
                _ => fail(&doctor_usage()),
            },
            Some(_) => fail(&doctor_usage()),
        },
        // The manifest describes the behaviour of one profile, so the command takes the same
        // options the daemon does and reports the profile they resolve to.
        Some("capabilities") => match parse_options(&args[1..], OptionContext::Inspect) {
            Ok((options, None)) => {
                term::write_stdout_line(
                    &serde_json::to_string_pretty(&control::capabilities_manifest(
                        options.cfg.profile,
                        options.cfg.production_exact,
                        &options.cfg.development_defaults,
                    ))
                    .unwrap_or_default(),
                );
                ExitCode::SUCCESS
            }
            Ok((_, Some(_))) => unreachable!("capabilities does not accept a positional argument"),
            Err(e) => fail_for(command, &e),
        },
        _ => usage(),
    }
}

/// `up` and `exec` after their options resolved: print the plan when one was asked for,
/// otherwise apply the inherited-emulator-environment policy and start.
fn run_or_plan(options: Options, exec: Option<ExecPlan>, command: &str) -> ExitCode {
    let parent = plan::parent_environment();
    if let Some(format) = options.plan {
        return plan::run(&options, exec.as_ref(), command, format, &parent);
    }
    if let Err(error) = plan::guard_inherited_env(&options, &parent) {
        return fail(&error);
    }
    daemon::run(options, exec)
}

/// Private bridge for the npm snapshot helper: parse without discovery, defaults or services.
fn test_world_config_command(args: &[String]) -> Result<(), CliError> {
    let [path] = args else {
        return Err(CliError::usage(
            "__test-world-config requires one config path",
        ));
    };
    let path = Path::new(path);
    let is_toml = path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("toml"));
    let (document, _) = read_config_file(path, is_toml)?;
    term::write_stdout_line(&document.to_string());
    Ok(())
}

const CONFIG_USAGE: &str = "usage: fireemu config show [--config <path>] [--firebase-json <path>] [--only <services>] [--changed|--explicit] [--json]\n       fireemu config lint [--config <path>] [--firebase-json <path>] [--json] [--deny-ineffective] [--allow <key>]... [--allow-file <path>]\n       fireemu config schema [--out <path>]";

/// What `config lint` reads from the command line besides the shared file flags.
#[derive(Default)]
struct LintOptions {
    deny: bool,
    deny_skipped_services: bool,
    allow: Vec<String>,
    only: Option<String>,
}

/// Reads an allow-list file (UTF-8, LF or CRLF line endings, optional byte order mark): one key or `prefix.*` per line; blank lines and `#` comments
/// (whole-line or trailing) are ignored.
fn read_allow_file(path: &str) -> Result<Vec<String>, CliError> {
    let bytes = std::fs::read(path).map_err(|e| {
        CliError::usage(format!(
            "--allow-file {}: cannot read: {e}",
            diagnostic_text(path)
        ))
    })?;
    let text = String::from_utf8(bytes).map_err(|_| {
        CliError::usage(format!(
            "--allow-file {}: the file is not valid UTF-8 (save it as UTF-8, with or without a byte order mark)",
            diagnostic_text(path)
        ))
    })?;
    // A UTF-8 byte order mark (Windows editors add one) belongs to no entry; `lines` already
    // accepts both LF and CRLF endings.
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    Ok(text
        .lines()
        .map(|line| line.split('#').next().unwrap_or("").trim())
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect())
}

/// `fireemu config schema [--out <path>]`: the JSON Schema this binary validates configuration
/// with, byte for byte, on stdout or in a file. Generated configuration files point at the
/// schema of their release tag; this prints the same bytes without the network.
fn config_schema_command(args: &[String]) -> Result<(), CliError> {
    let mut out: Option<&str> = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--out" if out.is_none() => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| CliError::usage("--out needs a value"))?;
                out = Some(value);
                index += 2;
            }
            other => {
                return Err(CliError::usage(format!(
                    "unknown argument {}\n{CONFIG_USAGE}",
                    diagnostic_text(other)
                )))
            }
        }
    }
    match out {
        Some(path) => init::replace_config(Path::new(path), config::CONFIG_SCHEMA_JSON.as_bytes()),
        None => {
            match std::io::Write::write_all(
                &mut std::io::stdout().lock(),
                config::CONFIG_SCHEMA_JSON.as_bytes(),
            ) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
                Err(e) => Err(CliError::refused(format!("cannot write the schema: {e}"))),
            }
        }
    }
}

#[allow(clippy::too_many_lines)]
fn config_command(args: &[String]) -> Result<(), CliError> {
    if args.first().map(String::as_str) == Some("schema") {
        return config_schema_command(&args[1..]);
    }
    let lint = match args.first().map(String::as_str) {
        Some("show") => false,
        Some("lint") => true,
        Some(other) => {
            return Err(CliError::usage(format!(
                "unknown config command {}; {CONFIG_USAGE}",
                diagnostic_text(other)
            )))
        }
        None => return Err(CliError::usage(CONFIG_USAGE)),
    };
    let mut flags = Vec::new();
    let mut json = false;
    let mut changed_only = false;
    let mut explicit_only = false;
    let mut lint_options = LintOptions::default();
    let mut only: Option<String> = None;
    let mut index = 1;
    while index < args.len() {
        match args[index].as_str() {
            "--json" => {
                json = true;
                index += 1;
            }
            "--changed" if !lint => {
                changed_only = true;
                index += 1;
            }
            "--explicit" if !lint => {
                explicit_only = true;
                index += 1;
            }
            "--config" | "--firebase-json" => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| CliError::usage(format!("{} needs a value", args[index])))?;
                flags.extend([args[index].clone(), value.clone()]);
                index += 2;
            }
            "--only" => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| CliError::usage("--only needs a value"))?;
                if lint {
                    lint_options.only = Some(value.clone());
                } else {
                    only = Some(value.clone());
                }
                index += 2;
            }
            "--deny-ineffective" if lint => {
                lint_options.deny = true;
                index += 1;
            }
            "--deny-skipped-services" if lint => {
                lint_options.deny_skipped_services = true;
                index += 1;
            }
            "--allow" if lint => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| CliError::usage("--allow needs a value"))?;
                lint_options.allow.push(value.clone());
                index += 2;
            }
            "--allow-file" if lint => {
                let value = args
                    .get(index + 1)
                    .ok_or_else(|| CliError::usage("--allow-file needs a value"))?;
                lint_options.allow.extend(read_allow_file(value)?);
                index += 2;
            }
            other => {
                return Err(CliError::usage(format!(
                    "unknown argument {}",
                    diagnostic_text(other)
                )))
            }
        }
    }
    if lint {
        return config_lint(&flags, json, &lint_options);
    }
    let selection = match &only {
        Some(services) => {
            Selection::parse(services).map_err(|e| CliError::usage(format!("--only: {}", e.0)))?
        }
        None => Selection::default(),
    };
    let mut raw = parse_raw_options(&flags, OptionContext::Start)?;
    let origin = discover_project_config(&mut raw)?;
    let (mut cfg, project_root, sources) =
        load_project_config(&raw, &selection).map_err(note_discovered(&origin))?;
    let project = resolve_project_dependent_config(&mut cfg, &origin, &project_root)?;
    let input = match &sources.canonical {
        Some(path) => config_document(&raw, path)?.0,
        None => serde_json::Value::Null,
    };
    let firebase = sources
        .firebase
        .as_ref()
        .map(|(path, _)| read_firebase_json(path).map(|(document, _)| document))
        .transpose()?;
    let canonical_file = sources
        .canonical
        .as_deref()
        .map(|path| diagnostic_path(path).to_string());
    let firebase_file = sources
        .firebase
        .as_ref()
        .map(|(path, _)| diagnostic_path(path).to_string());
    let mut rows = cfg.config_show_for(&input, &selection);
    for row in &mut rows {
        let key = row["key"].as_str().expect("key").to_owned();
        let canonical_explicit = row["source"].as_str() == Some("explicit");
        let canonical_pointer = format!("/{}", key.replace('.', "/"));
        let canonical_value = canonical_explicit
            .then(|| input.pointer(&canonical_pointer).cloned())
            .flatten();
        let (firebase_path, firebase_key) = match key.as_str() {
            "daemon.firestorePort" => ("/emulators/firestore/port", "emulators.firestore.port"),
            "daemon.httpPort" => ("/emulators/auth/port", "emulators.auth.port"),
            "daemon.storagePort" => ("/emulators/storage/port", "emulators.storage.port"),
            "daemon.functionsPort" => ("/emulators/functions/port", "emulators.functions.port"),
            "daemon.eventarcPort" => ("/emulators/eventarc/port", "emulators.eventarc.port"),
            "daemon.tasksPort" => ("/emulators/tasks/port", "emulators.tasks.port"),
            "daemon.pubsubPort" => ("/emulators/pubsub/port", "emulators.pubsub.port"),
            "daemon.databasePort" => ("/emulators/database/port", "emulators.database.port"),
            "daemon.hostingPort" => ("/emulators/hosting/port", "emulators.hosting.port"),
            "daemon.hubPort" => ("/emulators/hub/port", "emulators.hub.port"),
            "daemon.uiPort" => ("/emulators/ui/port", "emulators.ui.port"),
            "daemon.loggingPort" => ("/emulators/logging/port", "emulators.logging.port"),
            "rules.source" => ("/firestore", "firestore.rules"),
            "firestore.indexFile" => ("/firestore", "firestore.indexes"),
            "storage.rules" => ("/storage", "storage.rules"),
            "functions.source" => ("/functions", "functions"),
            _ => ("", ""),
        };
        if key == "firebaseJson" {
            // The file the daemon would actually read, not only the entry the canonical
            // configuration wrote (a --firebase-json, --config or discovered file wins).
            if let Some((path, via)) = &sources.firebase {
                row["value"] = diagnostic_path(path).to_string().into();
                row["source"] = match via {
                    FirebaseJsonVia::Reference => "explicit",
                    FirebaseJsonVia::ConfigFlag => "explicit (--config)",
                    FirebaseJsonVia::FirebaseJsonFlag
                        if matches!(origin, ConfigOrigin::Discovered(_)) =>
                    {
                        "discovered"
                    }
                    FirebaseJsonVia::FirebaseJsonFlag => "explicit (--firebase-json)",
                }
                .into();
                if matches!(via, FirebaseJsonVia::Reference) {
                    if let Some(file) = &canonical_file {
                        row["file"] = file.clone().into();
                        row["originKey"] = "firebaseJson".into();
                    }
                }
            } else {
                row["value"] = serde_json::Value::Null;
                row["source"] = "unset".into();
            }
        } else if key == "daemon.authProject" && project.is_some() {
            // The project resolved from .firebaserc replaces whatever the configuration said.
            row["source"] = ".firebaserc".into();
            row["file"] = diagnostic_path(&project_root.join(".firebaserc"))
                .to_string()
                .into();
            row["originKey"] = "projects.default".into();
            if let (Some(file), Some(value)) = (&canonical_file, canonical_value) {
                row["shadowed"] = serde_json::json!([{
                    "file": file,
                    "key": key,
                    "value": value,
                }]);
            }
        } else if !firebase_path.is_empty()
            && firebase
                .as_ref()
                .is_some_and(|f| firebase_json_sets_key(f, &key, firebase_path))
        {
            row["source"] = if row["value"].is_null() {
                "unset"
            } else {
                "explicit"
            }
            .into();
            if !row["value"].is_null() {
                if let Some(file) = &firebase_file {
                    row["file"] = file.clone().into();
                    row["originKey"] = firebase_key.into();
                }
                if let (Some(file), Some(value)) = (&canonical_file, canonical_value) {
                    row["shadowed"] = serde_json::json!([{
                        "file": file,
                        "key": key,
                        "value": value,
                    }]);
                }
            }
        } else if canonical_explicit {
            if let Some(file) = &canonical_file {
                row["file"] = file.clone().into();
                row["originKey"] = key.into();
            }
        }
    }
    if !cfg.database_rules.is_empty() {
        let value = if cfg.database_rules.len() == 1
            && matches!(
                cfg.database_rules[0].scope,
                config::DatabaseRulesScope::Default
            ) {
            serde_json::Value::String(
                diagnostic_path(Path::new(&cfg.database_rules[0].file)).to_string(),
            )
        } else {
            serde_json::Value::Array(
                cfg.database_rules
                    .iter()
                    .map(|entry| {
                        let mut obj = serde_json::Map::new();
                        match &entry.scope {
                            config::DatabaseRulesScope::Default => {}
                            config::DatabaseRulesScope::Instance(instance) => {
                                obj.insert("instance".to_owned(), serde_json::json!(instance));
                            }
                            config::DatabaseRulesScope::Target(target) => {
                                obj.insert("target".to_owned(), serde_json::json!(target));
                            }
                        }
                        obj.insert(
                            "rules".to_owned(),
                            serde_json::json!(diagnostic_path(Path::new(&entry.file)).to_string()),
                        );
                        serde_json::Value::Object(obj)
                    })
                    .collect(),
            )
        };
        let mut row = serde_json::json!({
            "key": "database.rules",
            "value": value,
            "source": "explicit",
            "description": "Realtime Database security rules file(s) configured in firebase.json.",
        });
        if let Some(file) = &firebase_file {
            row["file"] = file.clone().into();
            row["originKey"] = "database.rules".into();
        }
        rows.push(row);
    }
    if explicit_only {
        rows.retain(|row| {
            let source = row["source"].as_str().unwrap_or("");
            source.starts_with("explicit")
                || source == ".firebaserc"
                || (source == config::NO_EFFECT_SOURCE && !row["value"].is_null())
        });
    } else if changed_only {
        rows.retain(|row| {
            let source = row["source"].as_str().unwrap_or("");
            !(matches!(source, "default" | "default (schema)" | "unset")
                || (source == config::NO_EFFECT_SOURCE && row["value"].is_null()))
        });
    }
    if json {
        term::write_stdout_line(&serde_json::to_string_pretty(&rows).expect("configuration rows"));
    } else {
        for row in rows {
            let source = row["source"].as_str().expect("source");
            let key = row["key"].as_str().expect("key");
            if source == "unset" {
                term::write_stdout_line(&format!("{key} = (unset)"));
            } else {
                let value = if source == config::NO_EFFECT_SOURCE && row["value"].is_null() {
                    "(unset)".to_owned()
                } else {
                    row["value"].to_string()
                };
                let mut origin_note = source.to_owned();
                if let (Some(file), Some(origin_key)) =
                    (row["file"].as_str(), row["originKey"].as_str())
                {
                    if origin_key != key
                        || row["shadowed"].is_array()
                        || Some(file) != canonical_file.as_deref()
                    {
                        let _ = std::fmt::Write::write_fmt(
                            &mut origin_note,
                            format_args!(", {file} {origin_key}"),
                        );
                    }
                }
                if let Some(shadowed) = row["shadowed"].as_array() {
                    for entry in shadowed {
                        if let (Some(file), Some(shadow_key)) =
                            (entry["file"].as_str(), entry["key"].as_str())
                        {
                            let _ = std::fmt::Write::write_fmt(
                                &mut origin_note,
                                format_args!("; shadows {file} {shadow_key} = {}", entry["value"]),
                            );
                        }
                    }
                }
                term::write_stdout_line(&format!("{key} = {value} ({origin_note})"));
            }
            if let Some(effective) = row["effective"].as_object() {
                let surfaces: Vec<String> = effective
                    .iter()
                    .map(|(surface, state)| format!("{surface} = {}", state.as_str().unwrap_or("")))
                    .collect();
                let scope = only.as_deref().map_or_else(
                    || "every product selected".to_owned(),
                    |list| format!("--only {list}"),
                );
                term::write_stdout_line(&format!("  in effect ({scope}): {}", surfaces.join("; ")));
                if let Some(note) = row["note"].as_str() {
                    term::write_stdout_line(&format!("  note: {note}"));
                }
            }
        }
    }
    Ok(())
}

/// Whether `firebase.json` actually defines the target setting (not merely its parent section).
fn firebase_json_sets_key(firebase: &serde_json::Value, key: &str, pointer: &str) -> bool {
    match key {
        "rules.source" | "firestore.indexFile" => {
            let field = if key == "rules.source" {
                "rules"
            } else {
                "indexes"
            };
            match firebase.get("firestore") {
                Some(serde_json::Value::Object(map)) => {
                    map.get(field).and_then(serde_json::Value::as_str).is_some()
                }
                Some(serde_json::Value::Array(list)) => list.iter().any(|entry| {
                    let is_default = entry
                        .get("database")
                        .and_then(serde_json::Value::as_str)
                        .is_none_or(|db| db == "(default)");
                    is_default
                        && entry
                            .get(field)
                            .and_then(serde_json::Value::as_str)
                            .is_some()
                }),
                _ => false,
            }
        }
        "storage.rules" => match firebase.get("storage") {
            Some(serde_json::Value::Object(map)) => map
                .get("rules")
                .and_then(serde_json::Value::as_str)
                .is_some(),
            Some(serde_json::Value::Array(list)) => list.iter().any(|entry| {
                entry.get("target").is_none()
                    && entry
                        .get("rules")
                        .and_then(serde_json::Value::as_str)
                        .is_some()
            }),
            _ => false,
        },
        "functions.source" => match firebase.get("functions") {
            Some(serde_json::Value::Object(map)) => map
                .get("source")
                .and_then(serde_json::Value::as_str)
                .is_some(),
            Some(serde_json::Value::Array(list)) => list.iter().any(|entry| {
                entry
                    .get("source")
                    .and_then(serde_json::Value::as_str)
                    .is_some()
            }),
            _ => false,
        },
        _ => !pointer.is_empty() && firebase.pointer(pointer).is_some(),
    }
}
/// the project it names, the Storage rules targets and the Database rules instances. Returns
/// the project the `.firebaserc` resolves, if any.
fn resolve_project_dependent_config(
    cfg: &mut RuntimeConfig,
    origin: &ConfigOrigin,
    project_root: &Path,
) -> Result<Option<String>, CliError> {
    let rc = if matches!(origin, ConfigOrigin::Discovered(_)) {
        discovered_firebaserc(project_root).map_err(note_discovered(origin))?
    } else {
        read_firebaserc(project_root)?
    };
    let project = resolve_project(rc.as_ref(), None)?;
    if let Some(project) = &project {
        cfg.auth_project.clone_from(project);
    }
    if !cfg.storage_rules_by_target.is_empty() {
        let rc = rc.as_ref().ok_or_else(|| {
            CliError::refused(
                "firebase.json declares Storage targets but the project has no .firebaserc",
            )
        })?;
        let project = cfg.auth_project.clone();
        cfg.resolve_storage_rules_targets(rc, &project)?;
    }
    let hosting_project = cfg.auth_project.clone();
    cfg.resolve_hosting_targets(rc.as_ref(), &hosting_project)?;
    // firebase-tools resolves the rules targets only for a database it starts.
    if cfg.database_enabled {
        cfg.database_rules_resolved =
            cfg.database_rules_by_instance(rc.as_ref(), &cfg.auth_project)?;
    }
    Ok(project)
}

/// `fireemu config lint`: loads the configuration as `up` does (so a configuration the daemon
/// refuses fails here with the same message) and reports the settings it accepts and never
/// reads. With `--deny-ineffective` a setting the allow list does not cover fails the command.
#[allow(clippy::too_many_lines)]
fn config_lint(flags: &[String], json: bool, options: &LintOptions) -> Result<(), CliError> {
    config::check_allow_entries(&options.allow)
        .map_err(|e| CliError::usage(format!("--allow: {e}")))?;
    let mut raw = parse_raw_options(flags, OptionContext::Start)?;
    // The report below carries the notes; the loader would print each one a second time.
    raw.verbosity = Verbosity::Quiet;
    let selection = match &options.only {
        Some(services) => {
            Selection::parse(services).map_err(|e| CliError::usage(format!("--only: {}", e.0)))?
        }
        None => Selection::default(),
    };
    let origin = discover_project_config(&mut raw)?;
    let (mut cfg, project_root, sources) =
        load_project_config(&raw, &selection).map_err(note_discovered(&origin))?;
    resolve_project_dependent_config(&mut cfg, &origin, &project_root)?;
    let (path, settings) = match &sources.canonical {
        Some(path) => {
            let document = config_document(&raw, path)
                .map_err(note_discovered(&origin))?
                .0;
            (
                Some(diagnostic_path(path).to_string()),
                config::ineffective_settings(&document, &options.allow),
            )
        }
        None => (None, Vec::new()),
    };
    let denied: Vec<&str> = settings
        .iter()
        .filter(|setting| !setting.allowed)
        .map(|setting| setting.key)
        .collect();
    let skipped_json: Vec<serde_json::Value> = cfg
        .skipped_services
        .iter()
        .map(|entry| {
            serde_json::json!({
                "service": entry.service,
                "path": entry.path.as_ref().map(|p| diagnostic_path(p).to_string()),
                "reason": entry.reason,
            })
        })
        .collect();
    if json {
        let report = serde_json::json!({
            "config": path,
            "ineffective": settings
                .iter()
                .map(|s| serde_json::json!({"key": s.key, "note": s.note, "allowed": s.allowed}))
                .collect::<Vec<_>>(),
            "denied": denied,
            "skippedServices": skipped_json,
        });
        term::write_stdout_line(&serde_json::to_string_pretty(&report).expect("lint report"));
    } else {
        if let Some(path) = &path {
            if settings.is_empty() {
                term::write_stdout_line(&format!("{path}: no ineffective settings"));
            }
            for setting in &settings {
                let label = if setting.allowed {
                    "allowed"
                } else {
                    "ineffective"
                };
                term::write_stdout_line(&format!("{label}: {} ({path})", setting.note));
            }
        } else if cfg.skipped_services.is_empty() {
            term::write_stdout_line("no fireemu.toml or fireemu.json to lint; nothing is checked");
        }
        for entry in &cfg.skipped_services {
            let where_note = entry
                .path
                .as_ref()
                .map(|p| format!(" ({})", diagnostic_path(p)))
                .unwrap_or_default();
            term::write_stdout_line(&format!(
                "skipped: {}: {}{where_note}",
                diagnostic_text(&entry.service),
                diagnostic_text(&entry.reason)
            ));
        }
    }
    if options.deny && !denied.is_empty() {
        return Err(CliError::refused(format!(
            "{}: {} {} accepted but {} no effect ({}); remove {}, or allow {} with --allow <key> or --allow-file <path>",
            path.as_deref().unwrap_or("configuration"),
            denied.len(),
            if denied.len() == 1 { "setting is" } else { "settings are" },
            if denied.len() == 1 { "has" } else { "have" },
            denied.join(", "),
            if denied.len() == 1 { "it" } else { "them" },
            if denied.len() == 1 { "it" } else { "them" },
        )));
    }
    if options.deny_skipped_services && !cfg.skipped_services.is_empty() {
        let names: Vec<&str> = cfg
            .skipped_services
            .iter()
            .map(|entry| entry.service.as_str())
            .collect();
        return Err(CliError::refused(format!(
            "configured {} skipped due to configuration errors ({}); fix the configuration or exclude with --only",
            if names.len() == 1 { "service was" } else { "services were" },
            names.join(", "),
        )));
    }
    Ok(())
}

/// Prints the failure and returns its exit code.
fn fail(e: &CliError) -> ExitCode {
    errln!("error: {}", e.message);
    ExitCode::from(e.code)
}

/// The pointer to a command's options that an unknown argument is answered with.
fn options_hint(command: &str) -> String {
    format!("run `fireemu {command} --help` for the options")
}

/// Whether a usage failure is the parsers' "unknown argument" refusal.
fn is_unknown_argument(e: &CliError) -> bool {
    e.code == 2
        && (e.message.starts_with("unknown argument ")
            || e.message.starts_with("unknown init argument "))
}

/// [`fail`] for a failure of `command`: an unknown argument also says where the options are.
fn fail_for(command: &str, e: &CliError) -> ExitCode {
    if is_unknown_argument(e) {
        errln!("error: {} ({})", e.message, options_hint(command));
        ExitCode::from(e.code)
    } else {
        fail(e)
    }
}

fn doctor_usage() -> CliError {
    CliError::usage(format!(
        "usage: fireemu doctor [--connect http://127.0.0.1:<control port> | --export-dir <path>] ({})",
        options_hint("doctor")
    ))
}

/// Answers `--help`, `-h`, `help` and `<command> --help`; `None` when `args` ask for neither.
///
/// This runs before any command parses its arguments, so help is never delayed or replaced by
/// a configuration error, and nothing is started or written.
fn help_command(args: &[String]) -> Option<ExitCode> {
    let first = args.first()?.as_str();
    match first {
        "--help" | "-h" => {
            term::write_stdout(&help::overall_help());
            Some(ExitCode::SUCCESS)
        }
        "help" => Some(
            match args[1..].iter().map(String::as_str).collect::<Vec<_>>()[..] {
                [] | ["--help" | "-h"] => {
                    term::write_stdout(&help::overall_help());
                    ExitCode::SUCCESS
                }
                [name] => match help::Topic::for_command(name) {
                    Some(topic) => {
                        term::write_stdout(&help::command_help(topic));
                        ExitCode::SUCCESS
                    }
                    None => fail(&CliError::usage(format!(
                        "unknown command {name}; the commands are {}",
                        help::command_names()
                    ))),
                },
                _ => fail(&CliError::usage("usage: fireemu help [command]")),
            },
        ),
        name => {
            let topic = help::Topic::for_command(name)?;
            if !help::requested(topic, &args[1..]) {
                return None;
            }
            term::write_stdout(&help::command_help(topic));
            Some(ExitCode::SUCCESS)
        }
    }
}

/// `fireemu emulators:export <dir> [--project <id>] [--force]`.
///
/// Like the official command, this talks to a suite that is already running: it finds it
/// through the Emulator Hub locator file the daemon wrote (`<temp>/hub-<project>.json`) and
/// drives `POST /_admin/export`, so the export is written by the process that holds the
/// state rather than by a second one that would have none.
fn export_command(args: &[String]) -> Result<(), CliError> {
    let mut path: Option<PathBuf> = None;
    let mut project: Option<String> = None;
    let mut force = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--project" | "-P" => {
                project = Some(
                    args.get(i + 1)
                        .ok_or_else(|| CliError::usage("--project needs a value"))?
                        .clone(),
                );
                i += 2;
            }
            "--force" | "-f" => {
                force = true;
                i += 1;
            }
            other if other.starts_with('-') => {
                return Err(CliError::usage(format!("unknown argument {other}")))
            }
            other => {
                if path.is_some() {
                    return Err(CliError::usage("emulators:export takes one directory"));
                }
                path = Some(PathBuf::from(other));
                i += 1;
            }
        }
    }
    let path = path.ok_or_else(|| CliError::usage("emulators:export needs a directory"))?;
    if !force {
        import_export::may_overwrite(&path).map_err(CliError::refused)?;
    }
    let absolute = std::path::absolute(&path)
        .map_err(|e| CliError::refused(format!("{}: {e}", path.display())))?;

    let resolved = resolve_running_suite_project(project.as_deref())?;
    let project = resolved.project;
    let locator = hub::Locator::path_for(&project);
    // "Not there at all" is the ordinary case and says how to start a suite. Anything else the
    // locator might be -- a symlink, another user's file, a file anyone can write, a document
    // too large to be a locator -- is a refusal from the shared reader, because reaching the
    // origin this file names means presenting the run's control capability.
    if std::fs::symlink_metadata(&locator).is_err() {
        return Err(CliError::refused(format!(
            "no running fireemu suite for {project} ({}) was found: {} does not exist. Start one with `fireemu up --project {project}`, or name the project with --project.",
            resolved.origin,
            locator.display()
        )));
    }
    let document = hub::read_locator(&locator).map_err(CliError::refused)?;
    let origin = document
        .get("origins")
        .and_then(|o| o.get(0))
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| CliError::refused(format!("{} names no Hub origin", locator.display())))?;
    let address = hub::loopback_authority(origin).map_err(CliError::refused)?;
    let token = document
        .get("fireemuControlToken")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            CliError::refused(format!(
                "{} names no fireemu control capability",
                locator.display()
            ))
        })?;
    let body = serde_json::json!({
        "path": absolute.to_string_lossy(),
        "initiatedBy": "emulators:export",
    })
    .to_string();
    let (status, response) = post_json(&address, "/_admin/export", &body, token)
        .map_err(|e| CliError::refused(format!("the export request to {origin} failed: {e}")))?;
    if status != 200 {
        let message = serde_json::from_str::<serde_json::Value>(&response)
            .ok()
            .and_then(|v| {
                v.get("message")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned)
            })
            .unwrap_or(response);
        return Err(CliError::refused(format!("export failed: {message}")));
    }
    for warning in serde_json::from_str::<serde_json::Value>(&response)
        .ok()
        .and_then(|v| {
            v.get("warnings")
                .and_then(serde_json::Value::as_array)
                .cloned()
        })
        .unwrap_or_default()
    {
        if let Some(warning) = warning.as_str() {
            errln!("warning: {warning}");
        }
    }
    outln!("exported {project} to {}", absolute.display());
    Ok(())
}

/// Refuses a connection that did not land on this host's loopback interface.
///
/// The control capability is only ever presented to a peer whose address is loopback. A
/// locator naming `http://localhost:4400` passes the origin rule, but the name is resolved by
/// the host, so the address it resolved to is what decides.
fn refuse_non_loopback_peer(peer: std::net::SocketAddr) -> Result<(), String> {
    if peer.ip().is_loopback() {
        return Ok(());
    }
    Err(format!(
        "the Hub origin resolved to {}, which is not loopback; the control capability is not sent there",
        peer.ip()
    ))
}

/// One `POST` against a loopback Hub, written by hand: the binary carries a server-side
/// hyper only, and the Hub's answers are small enough to read in one go.
fn post_json(
    address: &str,
    path: &str,
    body: &str,
    control_token: &str,
) -> Result<(u16, String), String> {
    request_loopback_json("POST", address, path, Some(body), control_token)
}

fn request_loopback_json(
    method: &str,
    address: &str,
    path: &str,
    body: Option<&str>,
    control_token: &str,
) -> Result<(u16, String), String> {
    use std::io::{Read as _, Write as _};
    let mut stream = std::net::TcpStream::connect(address).map_err(|e| e.to_string())?;
    // `loopback_authority` has already refused every origin but a loopback one, and it accepts
    // the name `localhost` because that is what a locator usually spells. A name is resolved
    // by the host, and the host can be told to resolve it elsewhere (HOSTALIASES, /etc/hosts,
    // a search domain), so what the connection actually reached is checked before the control
    // capability is written to it.
    let peer = stream.peer_addr().map_err(|e| e.to_string())?;
    refuse_non_loopback_peer(peer)?;
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(120)))
        .map_err(|e| e.to_string())?;
    if let Some(body) = body {
        write!(
            stream,
            "{method} {path} HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {control_token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .map_err(|e| e.to_string())?;
    } else {
        write!(
            stream,
            "{method} {path} HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {control_token}\r\nConnection: close\r\n\r\n"
        )
        .map_err(|e| e.to_string())?;
    }
    stream.flush().map_err(|e| e.to_string())?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw).map_err(|e| e.to_string())?;
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((raw.as_str(), ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    Ok((status, body.to_owned()))
}

struct ResolvedSuiteProject {
    project: String,
    origin: String,
}

/// Resolves the project ID of a running suite using the same configuration discovery, linked
/// `firebaseJson` project root, and `.firebaserc` alias rules that `up` and `exec` use.
fn resolve_running_suite_project(explicit: Option<&str>) -> Result<ResolvedSuiteProject, CliError> {
    let mut raw = RawOptions {
        context: OptionContext::Inspect,
        verbosity: Verbosity::Quiet,
        ..RawOptions::default()
    };
    let origin = discover_project_config(&mut raw)?;
    let (cfg, project_root, sources) =
        load_project_config(&raw, &Selection::default()).map_err(note_discovered(&origin))?;
    let config_project = if sources.canonical.is_some()
        && cfg.auth_project != config::RuntimeConfig::default().auth_project
    {
        Some(cfg.auth_project)
    } else {
        None
    };
    let summary = config_origin_line(&origin, &sources);
    let config_note = (summary != "none (defaults)").then_some(summary);
    let rc_path = project_root.join(".firebaserc");
    let rc = discovered_firebaserc(&project_root)?;
    let (project, mut detail) = if let Some(requested) = explicit {
        match resolve_project(rc.as_ref(), Some(requested))? {
            Some(resolved) if resolved != requested => (
                resolved,
                format!("alias {requested:?} in {}", diagnostic_path(&rc_path)),
            ),
            Some(resolved) => (resolved, "--project".to_owned()),
            None => (requested.to_owned(), "--project".to_owned()),
        }
    } else if let Some(from_rc) = resolve_project(rc.as_ref(), None)? {
        (from_rc, format!("default in {}", diagnostic_path(&rc_path)))
    } else if let Some(from_cfg) = config_project {
        (from_cfg, "daemon.authProject".to_owned())
    } else {
        (
            config::RuntimeConfig::default().auth_project,
            "default".to_owned(),
        )
    };
    if let Some(note) = config_note {
        let _ = std::fmt::Write::write_fmt(&mut detail, format_args!("; config: {note}"));
    }
    Ok(ResolvedSuiteProject {
        project,
        origin: detail,
    })
}

fn load_running_locator(project: Option<&str>) -> Result<(String, serde_json::Value), CliError> {
    let resolved = resolve_running_suite_project(project)?;
    let project = resolved.project;
    let locator = hub::Locator::path_for(&project);
    if std::fs::symlink_metadata(&locator).is_err() {
        return Err(CliError::refused(format!(
            "no running fireemu suite for {project} ({}) was found: {} does not exist. Start one with `fireemu up --project {project}`, or name the project with --project.",
            resolved.origin,
            locator.display()
        )));
    }
    let document = hub::read_locator(&locator).map_err(CliError::refused)?;
    Ok((project, document))
}

fn is_allowed_locator_env_key(key: &str) -> bool {
    plan::EMULATOR_ENV.iter().any(|(name, _, _)| *name == key)
        || matches!(
            key,
            "FIREBASE_CONFIG"
                | "GOOGLE_CLOUD_PROJECT"
                | "GCLOUD_PROJECT"
                | "GOOGLE_CLOUD_QUOTA_PROJECT"
                | "FIREEMU_CONTROL_URL"
                | "FIREEMU_CONTROL_TOKEN"
                | "FIREEMU_FUNCTIONS_HOST"
                | "FIREEMU_HOSTING_HOST"
                | "FIREEMU_APP_CHECK_EMULATOR_HOST"
                | "FIREEMU_APP_CHECK_JWKS_URL"
                | "FIREBASE_STORAGE_EMULATOR_ADMIN_CAPABILITY"
                | "STORAGE_EMULATOR_HOST"
                | "FIREBASE_FIRESTORE_EMULATOR_ADDRESS"
        )
}

fn locator_environment(document: &serde_json::Value) -> Result<Vec<(String, String)>, CliError> {
    let map = document
        .get("fireemuEnvironment")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            CliError::refused(
                "the running suite locator does not carry fireemuEnvironment (start the suite with a current fireemu build)",
            )
        })?;
    let mut out = Vec::with_capacity(map.len());
    for (k, v) in map {
        if is_allowed_locator_env_key(k) {
            if let Some(s) = v.as_str() {
                out.push((k.clone(), s.to_owned()));
            }
        }
    }
    Ok(out)
}

fn locator_control_target(document: &serde_json::Value) -> Result<(String, String), CliError> {
    let control_url = document
        .get("fireemuControlUrl")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            CliError::refused(
                "the running suite locator does not carry fireemuControlUrl (start the suite with fireemu >= 0.72.0)",
            )
        })?;
    let address = hub::loopback_authority(control_url).map_err(CliError::refused)?;
    let token = document
        .get("fireemuControlToken")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| CliError::refused("the running suite locator carries no control token"))?;
    Ok((address, token.to_owned()))
}

fn env_command(args: &[String]) -> Result<(), CliError> {
    let mut project = None;
    let mut as_json = false;
    let mut as_shell = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--project" | "-P" => {
                project = Some(
                    args.get(i + 1)
                        .ok_or_else(|| CliError::usage("--project needs a value"))?
                        .clone(),
                );
                i += 2;
            }
            "--json" => {
                as_json = true;
                i += 1;
            }
            "--shell" | "--export" => {
                as_shell = true;
                i += 1;
            }
            "--help" | "-h" => {
                term::write_stdout(&help::command_help(help::Topic::Env));
                return Ok(());
            }
            other => return Err(CliError::usage(format!("unknown argument {other}"))),
        }
    }
    let (_, document) = load_running_locator(project.as_deref())?;
    let env = locator_environment(&document)?;
    if as_json {
        let map: std::collections::BTreeMap<String, String> = env.into_iter().collect();
        term::write_stdout_line(&serde_json::to_string_pretty(&map).unwrap_or_default());
    } else {
        for (k, v) in env {
            if as_shell {
                let escaped = v.replace('\'', "'\\''");
                term::write_stdout_line(&format!("export {k}='{escaped}'"));
            } else {
                term::write_stdout_line(&format!("{k}={v}"));
            }
        }
    }
    Ok(())
}

fn validate_log_verbosity(value: &str) -> Result<(), CliError> {
    if Verbosity::parse(value).is_none() {
        return Err(CliError::usage(format!(
            "--log-verbosity {value:?} is not one of quiet, silent, info, debug"
        )));
    }
    Ok(())
}

fn exec_attach_command(args: &[String]) -> ExitCode {
    let run = || -> Result<u8, CliError> {
        let mut project = None;
        let split = args.iter().position(|a| a == "--");
        let (flags, argv_after) = match split {
            Some(idx) => (&args[..idx], Some(&args[idx + 1..])),
            None => (args, None),
        };
        let mut positional = None;
        let mut i = 0;
        while i < flags.len() {
            match flags[i].as_str() {
                "--attach" => i += 1,
                "--help" | "-h" => {
                    term::write_stdout_line(
                        "usage: fireemu exec --attach [--project <id>] [--log-verbosity <level>] \"shell script\"\n       fireemu exec --attach [--project <id>] [--log-verbosity <level>] -- <command...>\nRun a command against an already-running fireemu suite.",
                    );
                    return Ok(0);
                }
                "--project" | "-P" => {
                    project = Some(
                        flags
                            .get(i + 1)
                            .ok_or_else(|| CliError::usage("--project needs a value"))?
                            .clone(),
                    );
                    i += 2;
                }
                "--log-verbosity" => {
                    let value = flags
                        .get(i + 1)
                        .ok_or_else(|| CliError::usage("--log-verbosity needs a value"))?;
                    validate_log_verbosity(value)?;
                    i += 2;
                }
                other if other.starts_with("--log-verbosity=") => {
                    validate_log_verbosity(&other["--log-verbosity=".len()..])?;
                    i += 1;
                }
                other if other.starts_with('-') => {
                    return Err(CliError::usage(format!(
                        "exec --attach does not accept {other} (only --project / -P, --log-verbosity, and --attach)"
                    )));
                }
                other => {
                    if positional.is_some() {
                        return Err(CliError::usage("exec --attach takes one shell command"));
                    }
                    positional = Some(other.to_owned());
                    i += 1;
                }
            }
        }
        let plan = match (argv_after, positional) {
            (Some(cmd), None) if !cmd.is_empty() => ExecCommand::Argv(cmd.to_vec()),
            (Some(_), None) => {
                return Err(CliError::usage("exec --attach needs a command after --"))
            }
            (Some(_), Some(_)) => {
                return Err(CliError::usage(
                    "exec --attach cannot combine a shell script with `-- <command...>`",
                ));
            }
            (None, Some(script)) => ExecCommand::Shell(script),
            (None, None) => return Err(CliError::usage("exec --attach needs a command")),
        };
        let (_, document) = load_running_locator(project.as_deref())?;
        let env = locator_environment(&document)?;
        let mut command = match &plan {
            ExecCommand::Shell(script) => {
                #[cfg(windows)]
                let mut c = {
                    let mut c = std::process::Command::new("cmd");
                    c.args(["/C", script]);
                    c
                };
                #[cfg(not(windows))]
                let mut c = {
                    let mut c = std::process::Command::new("sh");
                    c.args(["-c", script]);
                    c
                };
                c.envs(env.iter().map(|(k, v)| (k.as_str(), v.as_str())));
                c
            }
            ExecCommand::Argv(cmd_argv) => {
                let mut c = std::process::Command::new(&cmd_argv[0]);
                c.args(&cmd_argv[1..]);
                c.envs(env.iter().map(|(k, v)| (k.as_str(), v.as_str())));
                c
            }
        };
        let status = command
            .status()
            .map_err(|e| CliError::refused(format!("cannot run command: {e}")))?;
        Ok(u8::try_from(exit_code(status)).unwrap_or(1))
    };
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(e) => fail_for("exec", &e),
    }
}

fn parse_clock_duration_body(raw: &str) -> Result<serde_json::Value, CliError> {
    let trimmed = raw.trim();
    if trimmed.starts_with('P') || trimmed.starts_with("-P") {
        return Ok(serde_json::json!({ "duration": trimmed }));
    }
    // Support ergonomic shorthands like 5m, 30s, 2h, 500ms
    if let Some(ms) = trimmed.strip_suffix("ms") {
        let n: i64 = ms
            .parse()
            .map_err(|_| CliError::usage(format!("invalid duration {raw:?}")))?;
        return Ok(serde_json::json!({ "millis": n }));
    }
    if let Some(s) = trimmed.strip_suffix('s') {
        let n: i64 = s
            .parse()
            .map_err(|_| CliError::usage(format!("invalid duration {raw:?}")))?;
        return Ok(serde_json::json!({ "seconds": n }));
    }
    if let Some(m) = trimmed.strip_suffix('m') {
        let n: i64 = m
            .parse()
            .map_err(|_| CliError::usage(format!("invalid duration {raw:?}")))?;
        return Ok(serde_json::json!({ "seconds": n.saturating_mul(60) }));
    }
    if let Some(h) = trimmed.strip_suffix('h') {
        let n: i64 = h
            .parse()
            .map_err(|_| CliError::usage(format!("invalid duration {raw:?}")))?;
        return Ok(serde_json::json!({ "seconds": n.saturating_mul(3600) }));
    }
    if let Ok(seconds) = trimmed.parse::<i64>() {
        return Ok(serde_json::json!({ "seconds": seconds }));
    }
    Err(CliError::usage(format!(
        "invalid duration {raw:?}; use e.g. 30s, 5m, 2h, 500ms, or ISO 8601 (PT5M)"
    )))
}

fn clock_command(args: &[String]) -> Result<(), CliError> {
    let mut project = None;
    let mut allow_backwards = false;
    let mut rest = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--project" | "-P" => {
                project = Some(
                    args.get(i + 1)
                        .ok_or_else(|| CliError::usage("--project needs a value"))?
                        .clone(),
                );
                i += 2;
            }
            "--allow-backwards" => {
                allow_backwards = true;
                i += 1;
            }
            "--help" | "-h" => {
                term::write_stdout(&help::command_help(help::Topic::Clock));
                return Ok(());
            }
            other => {
                rest.push(other.to_owned());
                i += 1;
            }
        }
    }
    let (_, document) = load_running_locator(project.as_deref())?;
    let (address, token) = locator_control_target(&document)?;
    let (method, path, body) = match rest.first().map(String::as_str) {
        None | Some("get") => ("GET", "/v1/sessions/default", None),
        Some("freeze") => (
            "POST",
            "/v1/sessions/default/clock:freeze",
            Some("{}".to_owned()),
        ),
        Some("resume") => (
            "POST",
            "/v1/sessions/default/clock:resume",
            Some("{}".to_owned()),
        ),
        Some("advance") => {
            let dur = rest.get(1).ok_or_else(|| {
                CliError::usage("clock advance needs a duration (e.g. 5m, 30s, PT5M)")
            })?;
            let payload = parse_clock_duration_body(dur)?;
            (
                "POST",
                "/v1/sessions/default/clock:advance",
                Some(payload.to_string()),
            )
        }
        Some("set") => {
            let instant = rest
                .get(1)
                .ok_or_else(|| CliError::usage("clock set needs an ISO-8601 instant"))?;
            let payload =
                serde_json::json!({ "instant": instant, "allowBackwards": allow_backwards });
            (
                "POST",
                "/v1/sessions/default/clock:set",
                Some(payload.to_string()),
            )
        }
        Some(other) => {
            return Err(CliError::usage(format!(
                "unknown clock action {other:?} (expected get, advance, freeze, resume, or set)"
            )));
        }
    };
    let (status, response) = request_loopback_json(method, &address, path, body.as_deref(), &token)
        .map_err(CliError::refused)?;
    if !(200..300).contains(&status) {
        return Err(CliError::refused(format!(
            "control API {method} {path} returned HTTP {status}: {}",
            response.trim()
        )));
    }
    term::write_stdout_line(response.trim());
    Ok(())
}

fn ctl_command(args: &[String]) -> Result<(), CliError> {
    let mut project = None;
    let mut rest = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--project" | "-P" => {
                project = Some(
                    args.get(i + 1)
                        .ok_or_else(|| CliError::usage("--project needs a value"))?
                        .clone(),
                );
                i += 2;
            }
            "--help" | "-h" => {
                term::write_stdout(&help::command_help(help::Topic::Ctl));
                return Ok(());
            }
            other => {
                rest.push(other.to_owned());
                i += 1;
            }
        }
    }
    let method = rest
        .first()
        .ok_or_else(|| CliError::usage("ctl needs an HTTP method (GET, POST, PUT, PATCH, DELETE)"))?
        .to_ascii_uppercase();
    if !matches!(method.as_str(), "GET" | "POST" | "PUT" | "PATCH" | "DELETE") {
        return Err(CliError::usage(format!(
            "unsupported HTTP method {method:?}"
        )));
    }
    let path = rest.get(1).ok_or_else(|| {
        CliError::usage("ctl needs a Control API path (e.g. /v1/sessions/default)")
    })?;
    if !path.starts_with('/') {
        return Err(CliError::usage("ctl path must start with '/'"));
    }
    let body = rest.get(2).map(String::as_str);
    let (_, document) = load_running_locator(project.as_deref())?;
    let (address, token) = locator_control_target(&document)?;
    let (status, response) =
        request_loopback_json(&method, &address, path, body, &token).map_err(CliError::refused)?;
    if !(200..300).contains(&status) {
        return Err(CliError::refused(format!(
            "control API {method} {path} returned HTTP {status}: {}",
            response.trim()
        )));
    }
    term::write_stdout_line(response.trim());
    Ok(())
}

/// `exec [options] <script>` or `exec [options] -- <command...>`.
fn parse_exec(args: &[String]) -> Result<(Options, ExecPlan), CliError> {
    if let Some(split) = args.iter().position(|arg| arg == "--") {
        let command = args[split + 1..].to_vec();
        if command.is_empty() {
            return Err(CliError::usage("exec needs a command after --"));
        }
        let (options, positional) = parse_options(&args[..split], OptionContext::Exec)?;
        if positional.is_some() {
            return Err(CliError::usage(
                "exec cannot combine a positional shell script with `-- <command...>`",
            ));
        }
        return Ok((
            options,
            ExecPlan {
                command: ExecCommand::Argv(command),
            },
        ));
    }

    let (options, script) = parse_options(args, OptionContext::Exec)?;
    let script = script.ok_or_else(|| {
        CliError::usage("exec needs a positional shell script or `-- <command...>`")
    })?;
    Ok((
        options,
        ExecPlan {
            command: ExecCommand::Shell(script),
        },
    ))
}

/// Replaces the port of a `host:port` address, keeping the configured host.
fn with_port(addr: &str, port: u16) -> String {
    match addr.rsplit_once(':') {
        Some((host, _)) => format!("{host}:{port}"),
        None => format!("127.0.0.1:{port}"),
    }
}

/// One `--*-port` value.
fn port_arg(args: &[String], i: usize, flag: &str) -> Result<u16, CliError> {
    let raw = args
        .get(i + 1)
        .ok_or_else(|| CliError::usage(format!("{flag} needs a value")))?;
    raw.parse()
        .map_err(|e| CliError::usage(format!("{flag}: {e}")))
}

/// Whether `args[i]` is a value rather than the next flag. `--export-on-exit` and
/// `--inspect-functions` take an optional one, exactly as the official CLI does.
fn optional_value(args: &[String], i: usize) -> Option<&String> {
    args.get(i).filter(|v| !v.starts_with('-'))
}

/// An automatic auxiliary listener or the legacy numeric port selection.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AuxiliaryPort {
    Auto,
    Fixed(u16),
}

/// The parsed command line, before it is applied to a configuration.
#[derive(Default)]
#[allow(clippy::struct_excessive_bools)] // one switch per flag, read independently
struct RawOptions {
    /// The official `emulators:exec <script>` positional argument.
    positional_script: Option<String>,
    config_path: Option<PathBuf>,
    ready_file: Option<PathBuf>,
    seed_command: Option<String>,
    seed_ready_file: Option<PathBuf>,
    owner_stdin: bool,
    clock_start: Option<String>,
    test_world_hosting_roots: Option<PathBuf>,
    firebase_json: Option<PathBuf>,
    /// Whether the working directory is searched when neither `--config` nor `--firebase-json`
    /// is given (`--no-config-discovery` turns it off).
    config_discovery: ConfigDiscovery,
    /// The file the search found and the text read from the handle it was judged by.
    discovered_text: Option<(PathBuf, Result<String, String>)>,
    project: Option<String>,
    only: Option<Selection>,
    /// The `--only` list as typed, for `--plan`.
    only_text: Option<String>,
    firestore_port: Option<u16>,
    http_port: Option<u16>,
    storage_port: Option<u16>,
    functions_port: Option<u16>,
    hosting_port: Option<u16>,
    eventarc_port: Option<u16>,
    tasks_port: Option<u16>,
    pubsub_port: Option<u16>,
    database_port: Option<u16>,
    hub_port: Option<AuxiliaryPort>,
    context: OptionContext,
    ui_port: Option<AuxiliaryPort>,
    /// The official `emulators:exec --ui` opt-in.
    ui: bool,
    logging_port: Option<AuxiliaryPort>,
    functions_source: Option<String>,
    inspect_functions: Option<u16>,
    inspect_functions_dynamic: bool,
    verbosity: Verbosity,
    /// `--import <dir>`.
    import: Option<PathBuf>,
    /// `--export-on-exit [dir]`.
    export_on_exit: Option<ExportOnExit>,
    /// `--write-missing-indexes [file]` (`exec` only).
    write_missing_indexes: Option<WriteMissingIndexes>,
    /// `--plan`: resolve everything, print the plan and start nothing.
    plan: bool,
    /// `--json`: print the plan as JSON.
    json: bool,
    /// `--deny-inherited-emulator-env`.
    deny_inherited_env: bool,
    /// `--allow-inherited-emulator-env <NAME>`, repeatable.
    allow_inherited_env: Vec<String>,
}

/// What `--write-missing-indexes` named, before resolving against `firestore.indexes`.
#[derive(Debug, Clone)]
enum WriteMissingIndexes {
    /// `--write-missing-indexes <file>`.
    File(PathBuf),
    /// `--write-missing-indexes` with no value: use configured `firestore.indexes` or `firestore.indexes.json`.
    DefaultFile,
}

struct MissingIndexesOutput {
    path: PathBuf,
    explicit: bool,
}

/// What `--export-on-exit` named, before it is resolved against `--import`.
#[derive(Debug, Clone)]
enum ExportOnExit {
    /// `--export-on-exit <dir>`.
    Directory(PathBuf),
    /// `--export-on-exit` with no value: the `--import` directory, as the official CLI
    /// resolves it.
    ImportDirectory,
}

const MIN_INSPECT_PORT: u16 = 1024;

fn inspect_port_arg(raw: &str) -> Result<u16, CliError> {
    let invalid = || {
        CliError::usage(format!(
            "{raw:?} is not a valid port for debugging, please pass an integer between 1024 and 65535 or true for a dynamic port."
        ))
    };
    let port = raw.parse::<u16>().map_err(|_| invalid())?;
    if port < MIN_INSPECT_PORT {
        return Err(invalid());
    }
    Ok(port)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum OptionContext {
    Inspect,
    #[default]
    Start,
    Exec,
}

#[allow(clippy::too_many_lines)]
fn parse_raw_options(args: &[String], context: OptionContext) -> Result<RawOptions, CliError> {
    let mut raw = RawOptions {
        context,
        ..RawOptions::default()
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--owner-stdin" => {
                raw.owner_stdin = true;
                i += 1;
            }
            "--clock-start" => {
                raw.clock_start = Some(
                    args.get(i + 1)
                        .ok_or_else(|| CliError::usage("--clock-start needs an RFC 3339 instant"))?
                        .clone(),
                );
                i += 2;
            }
            "--plan" => {
                raw.plan = true;
                i += 1;
            }
            "--json" => {
                raw.json = true;
                i += 1;
            }
            "--deny-inherited-emulator-env" => {
                raw.deny_inherited_env = true;
                i += 1;
            }
            "--allow-inherited-emulator-env" => {
                raw.allow_inherited_env.push(
                    args.get(i + 1)
                        .ok_or_else(|| {
                            CliError::usage("--allow-inherited-emulator-env needs a variable name")
                        })?
                        .clone(),
                );
                i += 2;
            }
            "--ready-file" => {
                raw.ready_file =
                    Some(PathBuf::from(args.get(i + 1).ok_or_else(|| {
                        CliError::usage("--ready-file needs a value")
                    })?));
                i += 2;
            }
            "--seed" => {
                raw.seed_command = Some(
                    args.get(i + 1)
                        .ok_or_else(|| CliError::usage("--seed needs a command"))?
                        .clone(),
                );
                i += 2;
            }
            "--seed-ready-file" => {
                raw.seed_ready_file =
                    Some(PathBuf::from(args.get(i + 1).ok_or_else(|| {
                        CliError::usage("--seed-ready-file needs a value")
                    })?));
                i += 2;
            }
            "--config" => {
                raw.config_path = Some(PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| CliError::usage("--config needs a value"))?,
                ));
                i += 2;
            }
            "--firebase-json" => {
                raw.firebase_json =
                    Some(PathBuf::from(args.get(i + 1).ok_or_else(|| {
                        CliError::usage("--firebase-json needs a value")
                    })?));
                i += 2;
            }
            "--no-config-discovery" => {
                raw.config_discovery = ConfigDiscovery::Off;
                i += 1;
            }
            "--project" | "-P" => {
                raw.project = Some(
                    args.get(i + 1)
                        .ok_or_else(|| CliError::usage("--project needs a value"))?
                        .clone(),
                );
                i += 2;
            }
            "--only" => {
                // A bad selection is a usage failure (exit 2), not a configuration one: the
                // list came from the command line.
                let list = args
                    .get(i + 1)
                    .ok_or_else(|| CliError::usage("--only needs a list"))?;
                raw.only = Some(Selection::parse(list).map_err(|e| CliError::usage(e.0))?);
                raw.only_text = Some(list.clone());
                i += 2;
            }
            "--firestore-port" => {
                raw.firestore_port = Some(port_arg(args, i, "--firestore-port")?);
                i += 2;
            }
            "--storage-port" => {
                raw.storage_port = Some(port_arg(args, i, "--storage-port")?);
                i += 2;
            }
            "--http-port" | "--auth-port" => {
                raw.http_port = Some(port_arg(args, i, args[i].as_str())?);
                i += 2;
            }
            "--pubsub-port" => {
                raw.pubsub_port = Some(port_arg(args, i, "--pubsub-port")?);
                i += 2;
            }
            "--database-port" => {
                raw.database_port = Some(port_arg(args, i, "--database-port")?);
                i += 2;
            }
            "--functions-port" => {
                raw.functions_port = Some(port_arg(args, i, "--functions-port")?);
                i += 2;
            }
            "--hosting-port" => {
                raw.hosting_port = Some(port_arg(args, i, "--hosting-port")?);
                i += 2;
            }
            "--eventarc-port" => {
                raw.eventarc_port = Some(port_arg(args, i, "--eventarc-port")?);
                i += 2;
            }
            "--tasks-port" => {
                raw.tasks_port = Some(port_arg(args, i, "--tasks-port")?);
                i += 2;
            }
            "--ui-port" => {
                raw.ui_port = Some(if args.get(i + 1).is_some_and(|value| value == "auto") {
                    AuxiliaryPort::Auto
                } else {
                    AuxiliaryPort::Fixed(port_arg(args, i, "--ui-port")?)
                });
                i += 2;
            }
            "--ui" if context == OptionContext::Exec => {
                raw.ui = true;
                i += 1;
            }
            "--hub-port" => {
                raw.hub_port = Some(if args.get(i + 1).is_some_and(|value| value == "auto") {
                    AuxiliaryPort::Auto
                } else {
                    AuxiliaryPort::Fixed(port_arg(args, i, "--hub-port")?)
                });
                i += 2;
            }
            "--logging-port" => {
                raw.logging_port = Some(if args.get(i + 1).is_some_and(|value| value == "auto") {
                    AuxiliaryPort::Auto
                } else {
                    AuxiliaryPort::Fixed(port_arg(args, i, "--logging-port")?)
                });
                i += 2;
            }
            "--functions" => {
                raw.functions_source = Some(
                    args.get(i + 1)
                        .ok_or_else(|| CliError::usage("--functions needs a directory"))?
                        .clone(),
                );
                i += 2;
            }
            "--inspect-functions" => {
                let step = match optional_value(args, i + 1) {
                    Some(v) if v == "true" => {
                        raw.inspect_functions_dynamic = true;
                        2
                    }
                    Some(v) => {
                        raw.inspect_functions = Some(inspect_port_arg(v)?);
                        2
                    }
                    None => {
                        raw.inspect_functions_dynamic = true;
                        1
                    }
                };
                i += step;
            }
            "--log-verbosity" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| CliError::usage("--log-verbosity needs a value"))?;
                raw.verbosity = Verbosity::parse(value).ok_or_else(|| {
                    CliError::usage(format!(
                        "--log-verbosity {value:?} is not one of quiet, silent, info, debug"
                    ))
                })?;
                i += 2;
            }
            "--import" => {
                raw.import =
                    Some(PathBuf::from(args.get(i + 1).ok_or_else(|| {
                        CliError::usage("--import needs a directory")
                    })?));
                i += 2;
            }
            "--export-on-exit" => {
                let (dir, step) = match optional_value(args, i + 1) {
                    Some(v) => (ExportOnExit::Directory(PathBuf::from(v)), 2),
                    None => (ExportOnExit::ImportDirectory, 1),
                };
                raw.export_on_exit = Some(dir);
                i += step;
            }
            "--write-missing-indexes" => {
                raw.write_missing_indexes = Some(WriteMissingIndexes::DefaultFile);
                i += 1;
            }
            arg if arg.starts_with("--write-missing-indexes=") => {
                let path = &arg["--write-missing-indexes=".len()..];
                if path.is_empty() {
                    return Err(CliError::usage(
                        "--write-missing-indexes=<file> requires a non-empty file path",
                    ));
                }
                raw.write_missing_indexes = Some(WriteMissingIndexes::File(PathBuf::from(path)));
                i += 1;
            }
            other if context == OptionContext::Exec && !other.starts_with('-') => {
                if raw.positional_script.replace(other.to_owned()).is_some() {
                    return Err(CliError::usage(
                        "emulators:exec takes exactly one positional shell script",
                    ));
                }
                i += 1;
            }
            other => return Err(CliError::usage(format!("unknown argument {other}"))),
        }
    }
    Ok(raw)
}

/// Reads the file `--config` names. TOML always requires `schemaVersion`; JSON without it is a `firebase.json` unless fireemu-only keys reveal a missing version. Shared product sections and unrelated Firebase deploy keys remain valid.
fn read_config_file(path: &Path, is_toml: bool) -> Result<(serde_json::Value, bool), CliError> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| CliError::refused(format!("cannot read {}: {e}", diagnostic_path(path))))?;
    parse_config_text(path, &text, is_toml)
}

/// [`read_config_file`] for text already read: from the handle the search judged, when `path`
/// is the file it found.
#[allow(clippy::too_many_lines)]
fn parse_config_text(
    path: &Path,
    text: &str,
    is_toml: bool,
) -> Result<(serde_json::Value, bool), CliError> {
    let json: serde_json::Value = if is_toml {
        let value: toml::Value = toml::from_str(text).map_err(|error| {
            let position = error
                .span()
                .and_then(|span| text.get(..span.start))
                .map(|before| {
                    let line = before.bytes().filter(|byte| *byte == b'\n').count() + 1;
                    let column = before.rsplit('\n').next().unwrap_or("").chars().count() + 1;
                    format!(":{line}:{column}")
                })
                .unwrap_or_default();
            CliError::refused(format!(
                "{}{position}: {}",
                diagnostic_path(path),
                diagnostic_text(error.message())
            ))
        })?;
        if value.get("schemaVersion").is_none() {
            return Err(CliError::refused(format!(
                "{}: a TOML configuration must set schemaVersion = 1 (firebase.json is JSON only)",
                diagnostic_path(path)
            )));
        }
        let mut pending = vec![(String::new(), &value)];
        while let Some((key, value)) = pending.pop() {
            match value {
                toml::Value::Datetime(_) => {
                    return Err(CliError::refused(format!(
                        "{}: {}: TOML datetime values are not supported; use a quoted string",
                        diagnostic_path(path),
                        diagnostic_text(&key)
                    )))
                }
                toml::Value::Float(number) if !number.is_finite() => {
                    return Err(CliError::refused(format!(
                        "{}: {}: non-finite TOML numbers are not supported",
                        diagnostic_path(path),
                        diagnostic_text(&key)
                    )))
                }
                toml::Value::Table(table) => pending.extend(table.iter().map(|(name, value)| {
                    let name = if !name.is_empty()
                        && name
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
                    {
                        name.clone()
                    } else {
                        toml::Value::String(name.clone()).to_string()
                    };
                    (
                        if key.is_empty() {
                            name
                        } else {
                            format!("{key}.{name}")
                        },
                        value,
                    )
                })),
                toml::Value::Array(array) => pending.extend(
                    array
                        .iter()
                        .enumerate()
                        .map(|(index, value)| (format!("{key}[{index}]"), value)),
                ),
                _ => {}
            }
        }
        serde_json::to_value(value)
            .map_err(|error| CliError::refused(format!("{}: {error}", diagnostic_path(path))))?
    } else {
        serde_json::from_str(text).map_err(|e| {
            CliError::refused(format!("{} does not parse: {e}", diagnostic_path(path)))
        })?
    };
    let canonical = json.get("schemaVersion").is_some();
    if !canonical {
        // Do not use the filename or reject arbitrary Firebase deployment extensions.
        const FIREEMU_ONLY_KEYS: &[&str] = &[
            "firebaseJson",
            "profile",
            "productionExact",
            "bind",
            "projects",
            "limits",
            "rules",
            "appCheck",
            "events",
            "eventarc",
            "scheduler",
            "trace",
            "daemon",
        ];
        let key = FIREEMU_ONLY_KEYS
            .iter()
            .copied()
            .find(|key| json.get(*key).is_some())
            .map(str::to_owned)
            .or_else(|| {
                let auth = json.get("auth")?;
                config::AUTH_KEYS
                    .iter()
                    // Firebase deployment configuration also uses auth.providers. Without schemaVersion it remains deployment data, never a Fireemu seed.
                    .find(|key| **key != "providers" && auth.get(**key).is_some())
                    .map(|key| format!("auth.{key}"))
            });
        if let Some(key) = key {
            return Err(CliError::refused(format!(
                "{}: {key} requires a fireemu canonical configuration; add \"schemaVersion\": 1 and pass it with --config",
                diagnostic_path(path)
            )));
        }
    }
    Ok((json, canonical))
}

/// Reads a Firebase project configuration and refuses a canonical fireemu document.
fn read_firebase_json(path: &Path) -> Result<(serde_json::Value, PathBuf), CliError> {
    firebase_json_document(path, read_config_file(path, false)?)
}

/// Refuses a canonical fireemu document or a non-object where a `firebase.json` belongs.
fn firebase_json_document(
    path: &Path,
    (json, canonical): (serde_json::Value, bool),
) -> Result<(serde_json::Value, PathBuf), CliError> {
    if canonical {
        return Err(CliError::refused(format!(
            "{}: this is a fireemu canonical configuration (it has schemaVersion), not a firebase.json; pass it with --config",
            diagnostic_path(path)
        )));
    }
    if !json.is_object() {
        return Err(CliError::refused(format!(
            "{}: firebase.json must be an object",
            diagnostic_path(path)
        )));
    }
    Ok((json, path.to_path_buf()))
}

/// The directory paths inside a `firebase.json` are relative to.
fn project_dir(path: &Path) -> PathBuf {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

/// Reads the `.firebaserc` of a project directory once for alias and deploy-target resolution.
fn read_firebaserc(dir: &Path) -> Result<Option<serde_json::Value>, CliError> {
    let rc_path = dir.join(".firebaserc");
    let Ok(text) = std::fs::read_to_string(&rc_path) else {
        return Ok(None);
    };
    parse_firebaserc(&rc_path, &text).map(Some)
}

fn parse_firebaserc(rc_path: &Path, text: &str) -> Result<serde_json::Value, CliError> {
    serde_json::from_str(text)
        .map_err(|e| CliError::refused(format!("{} does not parse: {e}", diagnostic_path(rc_path))))
}

/// Reads the `.firebaserc` of a directory the search reached, unless any user can write it (see
/// `config_discovery::read_firebaserc`); a refused one is reported and ignored.
fn discovered_firebaserc(dir: &Path) -> Result<Option<serde_json::Value>, CliError> {
    let absolute = std::path::absolute(dir).unwrap_or_else(|_| dir.to_path_buf());
    match config_discovery::read_firebaserc(
        &absolute,
        config_discovery::stat,
        config_discovery::open,
    ) {
        Ok(None) => Ok(None),
        Ok(Some(text)) => {
            let rc_path = dir.join(config_discovery::FIREBASERC_FILE);
            let text = text.map_err(|e| {
                CliError::refused(format!("cannot read {}: {e}", diagnostic_path(&rc_path)))
            })?;
            parse_firebaserc(&rc_path, &text).map(Some)
        }
        Err(skipped) => {
            errln!(
                "{}",
                skipped_config_warning(
                    &skipped,
                    "the project is not taken from it (pass --project)"
                )
            );
            Ok(None)
        }
    }
}

/// Resolves `--project` against the already-read `.firebaserc`, when there is one.
fn resolve_project(
    rc: Option<&serde_json::Value>,
    requested: Option<&str>,
) -> Result<Option<String>, CliError> {
    match rc {
        Some(rc) => Ok(config::resolve_project_alias(rc, requested)?),
        None => Ok(requested.map(str::to_owned)),
    }
}

/// A port given on the command line overrides `firebase.json`, which overrides the canonical
/// configuration; the Hub and UI ports also remember that they were asked for explicitly.
fn apply_port_overrides(cfg: &mut RuntimeConfig, raw: &RawOptions) {
    if let Some(p) = raw.firestore_port {
        cfg.firestore_addr = with_port(&cfg.firestore_addr, p);
    }
    if let Some(p) = raw.http_port {
        cfg.http_addr = with_port(&cfg.http_addr, p);
    }
    if let Some(p) = raw.storage_port {
        cfg.storage_addr = with_port(&cfg.storage_addr, p);
    }
    if let Some(p) = raw.hosting_port {
        cfg.hosting_addr = with_port(&cfg.hosting_addr, p);
        cfg.hosting_addr_explicit = true;
    }
    if let Some(p) = raw.functions_port {
        cfg.functions_addr = with_port(&cfg.functions_addr, p);
    }
    if let Some(p) = raw.eventarc_port {
        cfg.eventarc_addr = with_port(&cfg.eventarc_addr, p);
        cfg.eventarc_enabled = true;
        cfg.eventarc_addr_explicit = true;
    }
    if let Some(p) = raw.tasks_port {
        cfg.tasks_addr = with_port(&cfg.tasks_addr, p);
        cfg.tasks_enabled = true;
        cfg.tasks_addr_explicit = true;
    }
    if let Some(p) = raw.pubsub_port {
        cfg.pubsub_addr = with_port(&cfg.pubsub_addr, p);
        cfg.pubsub_enabled = true;
    }
    if let Some(p) = raw.database_port {
        cfg.database_addr = with_port(&cfg.database_addr, p);
        cfg.database_enabled = true;
    }
    if let Some(selection) = raw.hub_port {
        let port = match selection {
            AuxiliaryPort::Auto => 0,
            AuxiliaryPort::Fixed(port) => port,
        };
        cfg.hub_auto_port = selection == AuxiliaryPort::Auto;
        cfg.hub_addr = with_port(&cfg.hub_addr, port);
        cfg.hub_addr_explicit = true;
    }
    if let Some(selection) = raw.ui_port {
        let (port, enabled) = match selection {
            AuxiliaryPort::Auto => (0, true),
            AuxiliaryPort::Fixed(port) => (port, port != 0),
        };
        cfg.ui_auto_port = selection == AuxiliaryPort::Auto;
        cfg.ui_addr = with_port(&cfg.ui_addr, port);
        cfg.ui_enabled = enabled;
        cfg.ui_addr_explicit = true;
    }
    if let Some(selection) = raw.logging_port {
        let (port, enabled) = match selection {
            AuxiliaryPort::Auto => (0, true),
            AuxiliaryPort::Fixed(port) => (port, port != 0),
        };
        cfg.logging_auto_port = selection == AuxiliaryPort::Auto;
        cfg.logging_addr = with_port(&cfg.logging_addr, port);
        cfg.logging_enabled = enabled;
        cfg.logging_addr_explicit = true;
    }
}

/// Whether `up` and `exec` look for configuration files in the working directory.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum ConfigDiscovery {
    #[default]
    On,
    /// `--no-config-discovery`.
    Off,
}

/// How the configuration files were chosen.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ConfigOrigin {
    /// `--config` or `--firebase-json` named them.
    Flags,
    /// Neither flag: the working directory was searched (see `config_discovery`).
    Discovered(config_discovery::Discovery),
    /// `--no-config-discovery`.
    DiscoveryOff,
    /// Neither flag, and the working directory could not be read.
    NoWorkingDirectory,
}

/// When neither `--config` nor `--firebase-json` is given, fills the one the working directory
/// supplies: its `fireemu.toml` or `fireemu.json`, else the nearest `firebase.json` (see `config_discovery`).
fn discover_project_config(raw: &mut RawOptions) -> Result<ConfigOrigin, CliError> {
    if raw.config_path.is_some() || raw.firebase_json.is_some() {
        return Ok(ConfigOrigin::Flags);
    }
    if raw.config_discovery == ConfigDiscovery::Off {
        return Ok(ConfigOrigin::DiscoveryOff);
    }
    let Ok(cwd) = std::env::current_dir() else {
        return Ok(ConfigOrigin::NoWorkingDirectory);
    };
    let discovery = config_discovery::discover(
        &cwd,
        &config_discovery::current_trust(),
        config_discovery::stat,
        config_discovery::open,
    );
    match &discovery.found {
        config_discovery::Discovered::Canonical(path, text) => {
            raw.config_path = Some(path.clone());
            raw.discovered_text = Some((path.clone(), text.clone()));
        }
        config_discovery::Discovered::FirebaseJson(path, text) => {
            raw.firebase_json = Some(path.clone());
            raw.discovered_text = Some((path.clone(), text.clone()));
        }
        config_discovery::Discovered::Ambiguous => {
            return Err(CliError::refused("both fireemu.toml and fireemu.json exist; remove one or select a file with --config"));
        }
        config_discovery::Discovered::Nothing => {}
    }
    if let Some(skipped) = &discovery.skipped {
        // A refused candidate never fails the run, but it must not go unnoticed either.
        errln!(
            "{}",
            skipped_config_warning(skipped, "the built-in defaults apply")
        );
    }
    Ok(ConfigOrigin::Discovered(discovery))
}

/// The warning for a candidate the search refused to load, or a directory it did not search,
/// naming what happens instead and the remedies.
fn skipped_config_warning(skipped: &config_discovery::Skipped, instead: &str) -> String {
    format!(
        "warning: config discovery skipped {}: it {}, so it may have been put there by someone else; {instead}. Load a file explicitly with --config or --firebase-json, or pass --no-config-discovery to silence this warning",
        diagnostic_path(&skipped.path),
        diagnostic_text(&skipped.reason)
    )
}

/// The configuration document at `path`: from the text the search judged when `path` is the
/// file it found (so the check and the read see the same file), else read from disk.
fn config_document(raw: &RawOptions, path: &Path) -> Result<(serde_json::Value, bool), CliError> {
    match &raw.discovered_text {
        Some((found, text)) if found == path => {
            let text = text.as_ref().map_err(|e| {
                CliError::refused(format!("cannot read {}: {e}", diagnostic_path(path)))
            })?;
            parse_config_text(
                path,
                text,
                raw.config_path.as_deref() == Some(path)
                    && path
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("toml")),
            )
        }
        _ => read_config_file(
            path,
            raw.config_path.as_deref() == Some(path)
                && path
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("toml")),
        ),
    }
}

/// The suffix of an error about a file the search found rather than one the user named.
const DISCOVERED_FILE_HINT: &str = "(this file was found by searching from the working directory, not named on the command line; pass --config or --firebase-json to choose the file, or --no-config-discovery to use none)";

/// Adds [`DISCOVERED_FILE_HINT`] to a failure while reading discovered configuration.
fn note_discovered(origin: &ConfigOrigin) -> impl Fn(CliError) -> CliError + '_ {
    move |mut error| {
        if matches!(origin, ConfigOrigin::Discovered(d) if d.found != config_discovery::Discovered::Nothing)
        {
            error.message = format!("{} {DISCOVERED_FILE_HINT}", error.message);
        }
        error
    }
}

/// How the loaded `firebase.json` was reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FirebaseJsonVia {
    /// `--firebase-json`, or found by the search.
    FirebaseJsonFlag,
    /// `--config` named a `firebase.json`.
    ConfigFlag,
    /// The canonical configuration's `firebaseJson` entry.
    Reference,
}

/// The files `load_project_config` read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ConfigSources {
    canonical: Option<PathBuf>,
    firebase: Option<(PathBuf, FirebaseJsonVia)>,
    /// The canonical configuration as parsed, for `--plan`.
    canonical_document: Option<serde_json::Value>,
    /// The `firebase.json` as parsed, for `--plan`.
    firebase_document: Option<serde_json::Value>,
}

/// The start banner's account of which configuration files were loaded.
fn config_origin_line(origin: &ConfigOrigin, sources: &ConfigSources) -> String {
    use config_discovery::Discovered;
    const DEFAULTS: &str = "built-in defaults apply, so no Security Rules are loaded";
    let how = match origin {
        ConfigOrigin::Discovered(discovery) if discovery.found == Discovered::Nothing => {
            return match &discovery.skipped {
                Some(skipped) => format!(
                    "none loaded: {} was skipped because it {} (see the warning); {DEFAULTS}",
                    diagnostic_path(&skipped.path),
                    diagnostic_text(&skipped.reason)
                ),
                None => format!(
                    "none found (no fireemu.toml or fireemu.json in the working directory, no firebase.json in it or the parents the search may enter); {DEFAULTS}"
                ),
            }
        }
        ConfigOrigin::DiscoveryOff => return format!("none (--no-config-discovery); {DEFAULTS}"),
        ConfigOrigin::NoWorkingDirectory => {
            return format!("none (the working directory cannot be read); {DEFAULTS}")
        }
        ConfigOrigin::Discovered(discovery)
            if matches!(&discovery.found, Discovered::FirebaseJson(path, _) if path.is_absolute()) =>
        {
            "found in a parent of the working directory, as firebase-tools finds it"
        }
        ConfigOrigin::Discovered(_) => "found in the working directory",
        ConfigOrigin::Flags => "",
    };
    let mut parts = Vec::new();
    if let Some(path) = &sources.canonical {
        let how = if how.is_empty() { "--config" } else { how };
        parts.push(format!("{} ({how})", diagnostic_path(path)));
    }
    match &sources.firebase {
        Some((path, via)) => {
            let how = match via {
                FirebaseJsonVia::Reference => "its firebaseJson entry",
                FirebaseJsonVia::ConfigFlag if how.is_empty() => "--config",
                FirebaseJsonVia::FirebaseJsonFlag if how.is_empty() => "--firebase-json",
                FirebaseJsonVia::ConfigFlag | FirebaseJsonVia::FirebaseJsonFlag => how,
            };
            parts.push(format!("{} ({how})", diagnostic_path(path)));
        }
        None => {
            // A firebase.json next to (or above) a canonical configuration that does not
            // reference it is easy to mistake for a loaded one, for example after `init` in a
            // subdirectory of a Firebase project.
            if let Some(canonical) = &sources.canonical {
                if let Some(unloaded) = unreferenced_firebase_json(canonical) {
                    parts.push(unloaded);
                }
            }
        }
    }
    parts.join("; ")
}

/// The nearest `firebase.json` at or above a canonical configuration that does not reference
/// one, described for the banner.
fn unreferenced_firebase_json(canonical: &Path) -> Option<String> {
    let dir = std::path::absolute(project_dir(canonical)).ok()?;
    let (depth, found) = dir
        .ancestors()
        .map(|d| d.join(config_discovery::FIREBASE_FILE))
        .enumerate()
        .find(|(_, candidate)| candidate.is_file())?;
    Some(if depth == 0 {
        "firebase.json beside it is not loaded (the canonical configuration has no firebaseJson entry)"
            .to_owned()
    } else {
        format!(
            "{} in a parent directory is not loaded (the canonical configuration has no firebaseJson entry)",
            diagnostic_path(&found)
        )
    })
}

fn load_project_config(
    raw: &RawOptions,
    only: &Selection,
) -> Result<(RuntimeConfig, PathBuf, ConfigSources), CliError> {
    let mut sources = ConfigSources::default();
    // `--config` carries either the canonical configuration or a firebase.json.
    let (mut cfg, firebase_from_config) = match &raw.config_path {
        Some(path) => {
            let (json, canonical) = config_document(raw, path)?;
            if canonical {
                sources.canonical = Some(path.clone());
                sources.canonical_document = Some(json.clone());
                let config = if raw.context == OptionContext::Inspect {
                    RuntimeConfig::inspect_json(&json)
                } else {
                    RuntimeConfig::from_json(&json)
                }
                .map_err(|error| {
                    CliError::refused(format!(
                        "{}: {}",
                        diagnostic_path(path),
                        diagnostic_text(&error.0)
                    ))
                })?;
                if raw.verbosity > Verbosity::Quiet {
                    for note in config::no_effect_notes(&json) {
                        errln!("note: {}: {note}", diagnostic_path(path));
                    }
                }
                let firebase = if raw.firebase_json.is_none() {
                    config::firebase_json_reference(&json)?
                        .map(|reference| project_dir(path).join(reference))
                        .map(|firebase_path| read_firebase_json(&firebase_path))
                        .transpose()?
                        .map(|firebase| (firebase, FirebaseJsonVia::Reference))
                } else {
                    None
                };
                (config, firebase)
            } else {
                (
                    RuntimeConfig::default(),
                    Some(((json, path.clone()), FirebaseJsonVia::ConfigFlag)),
                )
            }
        }
        None => (RuntimeConfig::default(), None),
    };
    // A firebase.json from `--firebase-json` wins over one that reached `--config`.
    let firebase = match &raw.firebase_json {
        Some(path) => Some((
            firebase_json_document(path, config_document(raw, path)?)?,
            FirebaseJsonVia::FirebaseJsonFlag,
        )),
        None => firebase_from_config,
    };
    let mut project_root = PathBuf::from(".");
    if let Some(((json, path), via)) = &firebase {
        sources.firebase = Some((path.clone(), *via));
        sources.firebase_document = Some(json.clone());
        project_root = project_dir(path);
        let report = cfg.apply_firebase_json(json, &project_root, only)?;
        for skipped in &mut cfg.skipped_services {
            if skipped.path.is_none() {
                skipped.path = Some(path.clone());
            }
        }
        if raw.verbosity > Verbosity::Quiet {
            for notice in &report.notices {
                errln!("note: {}: {notice}", diagnostic_path(path));
            }
        }
    }
    if let Some(path) = &raw.test_world_hosting_roots {
        let sites = cfg.hosting.as_deref_mut().ok_or_else(|| {
            CliError::refused("--test-world-hosting-roots requires configured Hosting sites")
        })?;
        let data = std::fs::read(path).map_err(|error| {
            CliError::refused(format!("cannot read {}: {error}", diagnostic_path(path)))
        })?;
        hosting::Config::parse_test_world_roots(sites, &data).map_err(|error| {
            CliError::refused(format!(
                "{}: {}",
                diagnostic_path(path),
                diagnostic_text(&error)
            ))
        })?;
    }
    Ok((cfg, project_root, sources))
}

#[allow(clippy::too_many_lines)] // the one place every option is resolved, in order
fn parse_options(
    args: &[String],
    context: OptionContext,
) -> Result<(Options, Option<String>), CliError> {
    // The supervisor puts its private Hosting handoff before the shared daemon options.
    let (hosting_roots, args) = match args {
        [flag, rest @ ..]
            if context == OptionContext::Start && flag == "--test-world-hosting-roots" =>
        {
            let (path, remaining) = rest
                .split_first()
                .ok_or_else(|| CliError::usage("--test-world-hosting-roots needs a value"))?;
            (Some(PathBuf::from(path)), remaining)
        }
        _ => (None, args),
    };
    let mut raw = parse_raw_options(args, context)?;
    if hosting_roots.is_some() && (!raw.owner_stdin || raw.ready_file.is_none()) {
        return Err(CliError::usage(
            "--test-world-hosting-roots requires up with --owner-stdin and --ready-file",
        ));
    }
    raw.test_world_hosting_roots = hosting_roots;
    // Taken before discovery fills in the files it found: the plan lists what was typed.
    let overrides = command_line_overrides(&raw);
    let plan_format = plan_format(&raw, context)?;
    let positional_script = raw.positional_script.clone();
    let only = raw.only.clone().unwrap_or_default();
    let origin = discover_project_config(&mut raw)?;
    let (mut cfg, project_root, sources) =
        load_project_config(&raw, &only).map_err(note_discovered(&origin))?;
    if let Ok(raw_env) = std::env::var("FIREEMU_AUTH_ALLOW_CROSS_PROJECT_ID_TOKENS") {
        let trimmed = raw_env.trim();
        if !trimmed.is_empty() {
            cfg.auth_allow_cross_project_id_tokens = match trimmed.to_ascii_lowercase().as_str() {
                "1" | "true" => true,
                "0" | "false" => false,
                _ => {
                    return Err(CliError::refused(format!(
                        "FIREEMU_AUTH_ALLOW_CROSS_PROJECT_ID_TOKENS must be true/false/1/0, got {trimmed:?}"
                    )));
                }
            };
        }
    }
    let config_origin = config_origin_line(&origin, &sources);
    let rc = if matches!(origin, ConfigOrigin::Discovered(_)) {
        discovered_firebaserc(&project_root).map_err(note_discovered(&origin))?
    } else {
        read_firebaserc(&project_root)?
    };
    let resolved_project = resolve_project(rc.as_ref(), raw.project.as_deref())?;
    let project_source = project_source(
        raw.project.as_deref(),
        resolved_project.as_deref(),
        rc.as_ref(),
        &sources,
    );
    if let Some(project) = resolved_project {
        // The alias, when `--project` named one, is what a codebase's `.env.<alias>` file is
        // keyed by (`findEnvfiles`). A `--project` value that is already a project ID is not
        // an alias, and neither is one that resolves to itself.
        cfg.functions_project_alias = raw
            .project
            .as_deref()
            .filter(|requested| *requested != project)
            .map(str::to_owned);
        cfg.auth_project = project;
    }
    if !cfg.storage_rules_by_target.is_empty() {
        let rc = rc.as_ref().ok_or_else(|| {
            CliError::refused(
                "firebase.json declares Storage targets but the project has no .firebaserc"
                    .to_owned(),
            )
        })?;
        let project = cfg.auth_project.clone();
        cfg.resolve_storage_rules_targets(rc, &project)?;
    }
    let hosting_project = cfg.auth_project.clone();
    cfg.resolve_hosting_targets(rc.as_ref(), &hosting_project)?;
    // firebase-tools resolves the rules targets only for a database it starts.
    if only.database && (cfg.database_enabled || only.explicit) {
        cfg.database_rules_resolved =
            cfg.database_rules_by_instance(rc.as_ref(), &cfg.auth_project)?;
    }
    if !only.functions {
        cfg.functions_source = None;
        cfg.functions_loaded.clear();
    }
    if let Some(start) = &raw.clock_start {
        cfg.clock_start = fireemu_core_types::time::LogicalInstant::parse_rfc3339(start)
            .map_err(|e| CliError::usage(format!("--clock-start: {e}")))?;
        cfg.clock_start_pinned = true;
    }
    apply_port_overrides(&mut cfg, &raw);
    // The official `emulators:exec` does not start the UI unless `--ui` is present. An
    // explicit fireemu `--ui-port` remains a stronger local override, including port zero.
    if context == OptionContext::Exec && raw.ui_port.is_none() {
        cfg.ui_enabled = raw.ui;
        if raw.ui {
            cfg.ui_addr_explicit = true;
        }
    }
    if let Some(dir) = raw.functions_source {
        // `--functions <dir>` names exactly one codebase, whatever `firebase.json` declares.
        cfg.functions_source = Some(dir);
        cfg.functions_loaded.clear();
    }
    let primary_selected = only.firestore
        || only.auth
        || only.storage
        || only.functions
        || only.hosting
        || only.pubsub
        || only.database
        || only.appcheck;
    let configured_support_selected =
        (only.eventarc && cfg.eventarc_enabled) || (only.tasks && cfg.tasks_enabled);
    if only.explicit && !primary_selected && !configured_support_selected {
        return Err(CliError::refused(
            "No emulators to start: Eventarc and Cloud Tasks are support emulators and a standalone --only selection must name a configured emulators.eventarc or emulators.tasks entry"
                .to_owned(),
        ));
    }
    if raw.inspect_functions.is_some() || raw.inspect_functions_dynamic {
        apply_inspect_functions(&mut cfg, raw.inspect_functions)?;
    }
    // Record the UI selection for `--plan`. The UI listener itself binds `cfg.ui_addr`
    // directly with `cfg.ui_enabled`, `cfg.ui_addr_explicit`, and `cfg.ui_auto_port`.
    let ui_selection = select_ui(&cfg, raw.ui_port, context);
    // `--export-on-exit` without a directory means "where --import read from", exactly as
    // the official CLI resolves it (`commandUtils.ts` `setExportOnExitOptions`). A target
    // that is the working directory or one of its parents is refused there too, because an
    // export replaces what the directory holds.
    let export_on_exit = resolve_export_on_exit(raw.export_on_exit, raw.import.as_deref())?;
    let write_missing_indexes = if let Some(target) = raw.write_missing_indexes {
        if cfg.profile != config::CompatibilityProfile::Strict {
            return Err(CliError::refused(
                "--write-missing-indexes requires the strict profile (the emulator profile assumes all composite indexes)",
            ));
        }
        cfg.firestore_missing_indexes = config::MissingIndexes::Report;
        Some(match target {
            WriteMissingIndexes::File(path) => MissingIndexesOutput {
                path,
                explicit: true,
            },
            WriteMissingIndexes::DefaultFile => MissingIndexesOutput {
                path: cfg
                    .firestore_databases
                    .get(fireemu_core_types::ids::DatabaseId::DEFAULT)
                    .and_then(|files| files.indexes.as_deref())
                    .or(cfg.index_file.as_deref())
                    .map_or_else(|| PathBuf::from("firestore.indexes.json"), PathBuf::from),
                explicit: false,
            },
        })
    } else {
        None
    };
    if plan_format.is_none() {
        if let Some(dir) = &raw.import {
            // A missing directory that `--export-on-exit` writes is the first run of a persisted
            // directory: the daemon starts it with no data (`import_export::nothing_to_import`).
            let first_run = import_export::is_export_on_exit(dir, export_on_exit.as_deref());
            if !dir.is_dir() && (!first_run || dir.exists()) {
                return Err(CliError::refused(format!(
                    "--import {}: no such directory",
                    dir.display()
                )));
            }
        }
    }
    plan::check_allowed_names(&raw.allow_inherited_env).map_err(CliError::usage)?;
    if raw.seed_ready_file.is_some() && raw.seed_command.is_none() {
        return Err(CliError::usage("--seed-ready-file requires --seed"));
    }
    if let (Some(ready), Some(seed_ready)) = (&raw.ready_file, &raw.seed_ready_file) {
        if resolved_output_file(ready) == resolved_output_file(seed_ready) {
            return Err(CliError::usage(
                "--seed-ready-file must be a different path from --ready-file",
            ));
        }
    }
    let facts = plan_facts(
        project_root,
        project_source,
        &sources,
        overrides,
        ui_selection,
    );
    Ok((
        Options {
            cfg,
            only,
            verbosity: raw.verbosity,
            import: raw.import,
            export_on_exit,
            write_missing_indexes,
            ready_file: raw.ready_file,
            seed_command: raw.seed_command,
            seed_ready_file: raw.seed_ready_file,
            owner_stdin: raw.owner_stdin,
            config_origin,
            plan: plan_format,
            inherited_env: plan::InheritedEnvPolicy {
                deny: raw.deny_inherited_env,
                allow: raw.allow_inherited_env,
            },
            facts,
        },
        positional_script,
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UiSelection {
    Default,
    Disabled,
    Auto,
    Fixed(u16),
}

fn select_ui(
    cfg: &config::RuntimeConfig,
    port: Option<AuxiliaryPort>,
    context: OptionContext,
) -> UiSelection {
    if port == Some(AuxiliaryPort::Auto) {
        UiSelection::Auto
    } else if cfg.ui_addr_explicit || context == OptionContext::Exec {
        let port = if cfg.ui_enabled {
            cfg.ui_addr
                .rsplit_once(':')
                .and_then(|(_, p)| p.parse().ok())
                .unwrap_or(config::DEFAULT_UI_PORT)
        } else {
            0
        };
        if port == 0 {
            UiSelection::Disabled
        } else {
            UiSelection::Fixed(port)
        }
    } else {
        UiSelection::Default
    }
}

/// What option resolution decided besides the configuration, for `--plan`.
fn plan_facts(
    project_root: PathBuf,
    project_source: String,
    sources: &ConfigSources,
    overrides: Vec<(String, String)>,
    ui: UiSelection,
) -> plan::Facts {
    plan::Facts {
        working_directory: std::env::current_dir().ok(),
        project_root,
        project_source,
        canonical: sources.canonical.clone(),
        canonical_document: sources.canonical_document.clone(),
        firebase: sources.firebase.clone().map(|(path, via)| {
            (
                path,
                matches!(via, FirebaseJsonVia::Reference),
                sources.firebase_document.clone().unwrap_or_default(),
            )
        }),
        overrides,
        ui,
    }
}

/// `--plan` and `--json`: how the plan prints, or `None` when none was asked for. `--json`
/// alone is a usage error, because there is nothing to print as JSON.
fn plan_format(
    raw: &RawOptions,
    context: OptionContext,
) -> Result<Option<plan::PlanFormat>, CliError> {
    if raw.plan {
        Ok(Some(if raw.json {
            plan::PlanFormat::Json
        } else {
            plan::PlanFormat::Text
        }))
    } else if raw.json && context != OptionContext::Inspect {
        Err(CliError::usage(
            "--json prints the plan, so it needs --plan",
        ))
    } else {
        Ok(None)
    }
}

/// Where the project ID of a run came from, for `--plan`: the word that names the rule
/// `parse_options` applied.
fn project_source(
    requested: Option<&str>,
    resolved: Option<&str>,
    rc: Option<&serde_json::Value>,
    sources: &ConfigSources,
) -> String {
    match (requested, resolved) {
        (Some(requested), Some(_)) => {
            let alias = rc
                .and_then(|rc| rc.get("projects"))
                .is_some_and(|projects| projects.get(requested).is_some());
            if alias {
                "--project alias in .firebaserc"
            } else {
                "--project"
            }
            .to_owned()
        }
        (None, Some(_)) => ".firebaserc default".to_owned(),
        _ => match (&sources.canonical, &sources.canonical_document) {
            (Some(path), Some(document)) if document.pointer("/daemon/authProject").is_some() => {
                format!(
                    "daemon.authProject in {}",
                    path.file_name().map_or_else(
                        || "the configuration".to_owned(),
                        |n| n.to_string_lossy().into_owned()
                    )
                )
            }
            _ => "built-in default".to_owned(),
        },
    }
}

/// The command-line options that override what the configuration files say, as the plan
/// lists them: flag and value, in a fixed order.
fn command_line_overrides(raw: &RawOptions) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut push = |flag: &str, value: Option<String>| {
        if let Some(value) = value {
            out.push((flag.to_owned(), value));
        }
    };
    let auxiliary = |port: Option<AuxiliaryPort>| {
        port.map(|port| match port {
            AuxiliaryPort::Auto => "auto".to_owned(),
            AuxiliaryPort::Fixed(port) => port.to_string(),
        })
    };
    push(
        "--config",
        raw.config_path.as_ref().map(|p| p.display().to_string()),
    );
    push(
        "--firebase-json",
        raw.firebase_json.as_ref().map(|p| p.display().to_string()),
    );
    push("--project", raw.project.clone());
    push("--only", raw.only_text.clone());
    push(
        "--firestore-port",
        raw.firestore_port.map(|p| p.to_string()),
    );
    push("--http-port", raw.http_port.map(|p| p.to_string()));
    push("--storage-port", raw.storage_port.map(|p| p.to_string()));
    push(
        "--functions-port",
        raw.functions_port.map(|p| p.to_string()),
    );
    push("--hosting-port", raw.hosting_port.map(|p| p.to_string()));
    push("--eventarc-port", raw.eventarc_port.map(|p| p.to_string()));
    push("--tasks-port", raw.tasks_port.map(|p| p.to_string()));
    push("--pubsub-port", raw.pubsub_port.map(|p| p.to_string()));
    push("--database-port", raw.database_port.map(|p| p.to_string()));
    push("--hub-port", auxiliary(raw.hub_port));
    push("--ui-port", auxiliary(raw.ui_port));
    push("--logging-port", auxiliary(raw.logging_port));
    push("--functions", raw.functions_source.clone());
    push(
        "--import",
        raw.import.as_ref().map(|p| p.display().to_string()),
    );
    push(
        "--write-missing-indexes",
        raw.write_missing_indexes.as_ref().map(|mode| match mode {
            WriteMissingIndexes::DefaultFile => "true".to_owned(),
            WriteMissingIndexes::File(path) => path.display().to_string(),
        }),
    );
    out
}

/// Resolves `--export-on-exit` against `--import` and refuses a target that would replace
/// the working directory.
///
/// Without a directory of its own the flag means "where `--import` read from", exactly as
/// the official CLI resolves it (`commandUtils.ts` `setExportOnExitOptions`), and a target
/// that is the working directory or one of its parents is refused there too -- an export
/// replaces what the directory holds.
fn resolve_export_on_exit(
    requested: Option<ExportOnExit>,
    import: Option<&Path>,
) -> Result<Option<PathBuf>, CliError> {
    let dir = match requested {
        None => return Ok(None),
        Some(ExportOnExit::Directory(dir)) => dir,
        Some(ExportOnExit::ImportDirectory) => import
            .ok_or_else(|| {
                CliError::usage(
                    "--export-on-exit must be used with --import, or be given a directory of its own",
                )
            })?
            .to_path_buf(),
    };
    // The directory is made absolute here, where the working directory is still the one the
    // user typed the flag in. A one-element relative name like `out` otherwise reaches the
    // publication stage with the empty path as its parent, and restricting the permissions of
    // "" fails with ENOENT at exit, after the command has already run: the export is lost and
    // the command's own exit status hides it. `emulators:export` absolutizes for this reason
    // too, and the official CLI resolves `--export-on-exit=out` against the working directory.
    let absolute = std::path::absolute(&dir)
        .map_err(|e| CliError::refused(format!("--export-on-exit {}: {e}", dir.display())))?;
    let resolved = std::fs::canonicalize(&absolute).unwrap_or_else(|_| absolute.clone());
    if let Ok(cwd) = std::env::current_dir() {
        if cwd.starts_with(&resolved) {
            return Err(CliError::refused(format!(
                "--export-on-exit {}: that is the working directory or one of its parents, and an export replaces what the directory holds; choose a dedicated directory",
                dir.display()
            )));
        }
    }
    // The export at exit uses the path the preflight resolved, so a symlink made on the way
    // while the suite runs is never followed.
    let export_path =
        fireemu_export_publication::preflight(&absolute).map_err(CliError::refused)?;
    import_export::may_overwrite(&export_path).map_err(CliError::refused)?;
    Ok(Some(export_path))
}

/// `--inspect-functions [port]`: the bundled runner is a Node script, so the inspector is
/// Node's own `--inspect=<port>` flag placed before it. A configured `functions.runner`
/// that is not Node cannot be given one, and saying so is better than starting without it.
fn apply_inspect_functions(cfg: &mut RuntimeConfig, port: Option<u16>) -> Result<(), CliError> {
    if let Some(command) = &cfg.functions_runner {
        let program = std::path::Path::new(&command[0])
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        if program != "node" {
            return Err(CliError::refused(format!(
                "--inspect-functions: the configured functions.runner starts {:?}, not node, so it takes no --inspect flag; remove functions.runner or drop --inspect-functions",
                command[0]
            )));
        }
    }
    cfg.functions_inspect_port = port;
    cfg.functions_inspect_dynamic = port.is_none();
    Ok(())
}

/// The address a client on this host connects to for a listener bound to `addr`: the loopback
/// address of its family for an unspecified one (`0.0.0.0`, `::`), `addr` otherwise.
fn connectable(addr: std::net::SocketAddr) -> std::net::SocketAddr {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    match addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => (Ipv4Addr::LOCALHOST, addr.port()).into(),
        IpAddr::V6(ip) if ip.is_unspecified() => (Ipv6Addr::LOCALHOST, addr.port()).into(),
        _ => addr,
    }
}

/// One warning per product listener that is reachable from other hosts: the emulators serve
/// without a credential, so a listener off loopback is worth a line at every start.
fn network_exposure_warnings(listeners: &[(&str, Option<std::net::SocketAddr>)]) -> Vec<String> {
    listeners
        .iter()
        .filter_map(|(name, addr)| addr.map(|addr| (name, addr)))
        .filter(|(_, addr)| !addr.ip().to_canonical().is_loopback())
        .map(|(name, addr)| {
            format!(
                "{name} listens on {addr}, reachable from other hosts without a credential (network.allowNonLoopbackHosts); the control API answers loopback peers only"
            )
        })
        .collect()
}

/// The addresses the daemon actually bound, per service. `None` means the service was not
/// selected and nothing listens for it.
#[derive(Debug, Clone)]
struct BoundAddrs {
    /// Firestore gRPC + REST + `WebChannel`.
    firestore: Option<std::net::SocketAddr>,
    /// Identity Toolkit. `None` when `auth` was not selected; the control listener below is
    /// bound either way.
    auth: Option<std::net::SocketAddr>,
    /// Storage.
    storage: Option<std::net::SocketAddr>,
    /// Functions HTTP.
    functions: Option<std::net::SocketAddr>,
    /// Hosting HTTP.
    hosting: Option<std::net::SocketAddr>,
    /// Every Hosting site endpoint, in `firebase.json` order.
    hosting_sites: Vec<std::net::SocketAddr>,
    /// Eventarc HTTP, present only as a dependency of a loaded Functions runtime.
    eventarc: Option<std::net::SocketAddr>,
    /// Cloud Tasks HTTP, present only as a dependency of a loaded Functions runtime.
    tasks: Option<std::net::SocketAddr>,
    /// Pub/Sub gRPC.
    pubsub: Option<std::net::SocketAddr>,
    /// Realtime Database (REST, WebSocket and long polling on one port).
    database: Option<std::net::SocketAddr>,
    /// The Emulator Hub, when its port could be bound.
    hub: Option<std::net::SocketAddr>,
    /// The Emulator UI, when it is enabled and its port could be bound.
    ui: Option<std::net::SocketAddr>,
    /// The Logging emulator WebSocket, when it is enabled and its port could be bound.
    logging: Option<std::net::SocketAddr>,
    /// The control API and App Check listener. Always bound: it is fireemu's own plane, not
    /// an emulated product, and the UI, the SDK smokes and `exec` all need it. It is the
    /// same socket as `auth` whenever `auth` is selected.
    control: std::net::SocketAddr,
}

/// The environment `exec` gives its command: the canonical emulator host variables of the
/// selected services and nothing else.
///
/// The names and formats are the ones `firebase-tools@15.28.2` writes in
/// `src/emulator/env.ts` (`setEnvVarsForEmulators`): `FIRESTORE_EMULATOR_HOST` and its
/// `FIREBASE_FIRESTORE_EMULATOR_ADDRESS` alias, `FIREBASE_AUTH_EMULATOR_HOST`,
/// `FIREBASE_STORAGE_EMULATOR_HOST` **without** a scheme next to `STORAGE_EMULATOR_HOST`
/// **with** one, `FIREBASE_DATABASE_EMULATOR_HOST` as a bare `host:port` when the Realtime
/// Database runs, and `FIREBASE_EMULATOR_HUB` as a bare `host:port`.
///
/// Like the official CLI, selected endpoints override inherited values; endpoints for other
/// emulators remain inherited so removing a routing variable cannot send a SDK to production.
/// fireemu additionally sets `GOOGLE_CLOUD_PROJECT` next to `GCLOUD_PROJECT`.
///
/// `STORAGE_EMULATOR_HOST` is the plain `http://host:port`, like the official CLI, except
/// while Storage App Check is `enforced` with `appCheck.storageServerRequests` set to
/// `capability`: then it also carries the per-run Admin Storage capability (see the comment at
/// the push).
fn child_environment(
    cfg: &RuntimeConfig,
    only: &Selection,
    addrs: &BoundAddrs,
    control_token: &str,
    storage_admin_capability: &str,
) -> Vec<(String, String)> {
    let mut env = vec![
        ("GOOGLE_CLOUD_PROJECT".to_owned(), cfg.auth_project.clone()),
        ("GCLOUD_PROJECT".to_owned(), cfg.auth_project.clone()),
        ("FIREEMU_CONTROL_TOKEN".to_owned(), control_token.to_owned()),
        (
            "FIREEMU_CONTROL_URL".to_owned(),
            format!("http://{}/v1/", addrs.control),
        ),
    ];
    if let Some(addr) = addrs.firestore {
        env.push(("FIRESTORE_EMULATOR_HOST".to_owned(), addr.to_string()));
        env.push((
            "FIREBASE_FIRESTORE_EMULATOR_ADDRESS".to_owned(),
            addr.to_string(),
        ));
    }
    if let Some(addr) = addrs.auth {
        env.push(("FIREBASE_AUTH_EMULATOR_HOST".to_owned(), addr.to_string()));
    }
    if let Some(addr) = addrs.storage {
        env.push((
            "FIREBASE_STORAGE_EMULATOR_HOST".to_owned(),
            addr.to_string(),
        ));
        // The Admin Storage capability rides in the URL userinfo, the only channel the
        // unmodified Google client forwards to a custom endpoint, and only while Storage App
        // Check enforcement makes it necessary: `appCheck.storageServerRequests = "capability"`
        // under `enforced`. `@google-cloud/storage` 8.1 and later (`firebase-admin` 14.4 and
        // later) refuse a URL with embedded credentials, so every other run, `loopback`
        // included, gets the plain endpoint those versions can use.
        let endpoint = if only.app_check_mode(&cfg.app_check, config::AppCheckService::Storage)
            == fireemu_core_app_check::verify::BaselineMode::Enforced
            && cfg.app_check.storage_server_requests
                == fireemu_adapter_http::storage::StorageServerRequests::Capability
        {
            format!("http://fireemu:{storage_admin_capability}@{addr}")
        } else {
            format!("http://{addr}")
        };
        env.push(("STORAGE_EMULATOR_HOST".to_owned(), endpoint));
    }
    if let Some(addr) = addrs.functions {
        env.push(("FIREEMU_FUNCTIONS_HOST".to_owned(), addr.to_string()));
    }
    if let Some(addr) = addrs.hosting {
        env.push(("FIREEMU_HOSTING_HOST".to_owned(), addr.to_string()));
    }
    if let Some(addr) = addrs.eventarc {
        env.push((
            "CLOUD_EVENTARC_EMULATOR_HOST".to_owned(),
            format!("http://{addr}"),
        ));
    }
    if let Some(addr) = addrs.tasks {
        env.push(("CLOUD_TASKS_EMULATOR_HOST".to_owned(), addr.to_string()));
    }
    if let Some(addr) = addrs.pubsub {
        // The canonical variable the Google client libraries read to reach a Pub/Sub emulator;
        // it carries host:port with no scheme (`emulator.ts` `PUBSUB_EMULATOR_HOST`).
        env.push(("PUBSUB_EMULATOR_HOST".to_owned(), addr.to_string()));
    }
    if let Some(addr) = addrs.database {
        // A bare host:port, as `firebase emulators:exec` writes it and the SDKs read it.
        env.push((
            "FIREBASE_DATABASE_EMULATOR_HOST".to_owned(),
            addr.to_string(),
        ));
    }
    if let Some(addr) = addrs.hub {
        env.push(("FIREBASE_EMULATOR_HUB".to_owned(), addr.to_string()));
    }
    if let Some(addr) = addrs.logging {
        // `FIREBASE_LOGGING_EMULATOR_HOST` is a bare host:port, as `loggingEmulator.js` reads it.
        env.push((
            "FIREBASE_LOGGING_EMULATOR_HOST".to_owned(),
            addr.to_string(),
        ));
    }
    // App Check shares the control listener, so its variables name that address.
    if only.app_check_available(&cfg.app_check) {
        env.push((
            "FIREEMU_APP_CHECK_EMULATOR_HOST".to_owned(),
            addrs.control.to_string(),
        ));
        env.push((
            "FIREEMU_APP_CHECK_JWKS_URL".to_owned(),
            format!("http://{}/v1/jwks", addrs.control),
        ));
    }
    // `firebase emulators:exec` synthesises FIREBASE_CONFIG from the project when the
    // command does not already carry one (`commandUtils.ts` `runScript`).
    if std::env::var_os("FIREBASE_CONFIG").is_none() {
        env.push((
            "FIREBASE_CONFIG".to_owned(),
            functions::firebase_config_for(
                &cfg.auth_project,
                cfg.storage_default_bucket,
                cfg.profile,
            ),
        ));
    }
    env
}

/// The command runs in its own process group when the supervisor is not on a terminal
/// (CI, a script), so a signal reaches its whole tree; on a terminal it stays in the
/// foreground group so it keeps the terminal and receives Ctrl-C itself.
///
/// The answer is taken once, the first time it is asked (the stop-signal handlers ask it at
/// startup), and kept: after the terminal hangs up stdin stops being a terminal, and a command
/// spawned in the foreground group would otherwise be signalled as a process group it never had.
#[cfg(not(windows))]
fn own_process_group() -> bool {
    static OWN_GROUP: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *OWN_GROUP.get_or_init(|| {
        use std::io::IsTerminal as _;
        !std::io::stdin().is_terminal()
    })
}

#[cfg(unix)]
fn shell_child_command(script: &str) -> (tokio::process::Command, String) {
    let mut command = tokio::process::Command::new("/bin/sh");
    command.args(["-c", script]);
    (command, "/bin/sh".to_owned())
}

#[cfg(windows)]
fn shell_child_command(script: &str) -> (tokio::process::Command, String) {
    use std::os::windows::process::CommandExt as _;

    let shell = std::env::var_os("ComSpec")
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "cmd.exe".into());
    let mut command = tokio::process::Command::new(&shell);
    let is_cmd = std::path::Path::new(&shell)
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            name.eq_ignore_ascii_case("cmd") || name.eq_ignore_ascii_case("cmd.exe")
        });
    if is_cmd {
        command
            .as_std_mut()
            .raw_arg("/d")
            .raw_arg("/s")
            .raw_arg("/c")
            .raw_arg(format!("\"{script}\""));
    } else {
        command.args(["-c", script]);
    }
    (command, shell.to_string_lossy().into_owned())
}

#[cfg(not(windows))]
type ExecChild = tokio::process::Child;

#[cfg(windows)]
type ExecChild = Box<dyn TokioChildWrapper>;

/// Observe the private owner pipe without retaining a Tokio blocking worker at shutdown.
async fn owner_input_closed(enabled: bool) {
    if !enabled {
        std::future::pending::<()>().await;
    }
    let (closed, receiver) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        use std::io::Read;
        let mut input = std::io::stdin().lock();
        let mut bytes = [0; 512];
        while input.read(&mut bytes).is_ok_and(|count| count > 0) {}
        let _ = closed.send(());
    });
    let _ = receiver.await;
}

/// Package-private Windows command owner. Killing this supervisor closes its Job Object,
/// retiring the complete command tree even if the original command leader already exited.
#[cfg(windows)]
fn supervise_world_command(arguments: &[String]) -> ExitCode {
    let Some((program, args)) = arguments.split_first() else {
        return ExitCode::FAILURE;
    };
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return ExitCode::FAILURE;
    };
    runtime.block_on(async {
        let mut command = tokio::process::Command::new(program);
        command.args(args).stdin(std::process::Stdio::null());
        let mut wrapped = TokioCommandWrap::from(command);
        wrapped.wrap(JobObject).wrap(KillOnDrop);
        let Ok(mut child) = wrapped.spawn() else {
            return ExitCode::FAILURE;
        };
        let status = tokio::select! {
            status = child.inner_mut().wait() => status.ok(),
            () = owner_input_closed(true) => None,
        };
        let _ = child.start_kill();
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            Box::into_pin(child.wait()),
        )
        .await;
        status
            .and_then(|value| value.code())
            .and_then(|value| u8::try_from(value).ok())
            .map_or(ExitCode::FAILURE, ExitCode::from)
    })
}

fn spawn_child(plan: &ExecPlan, env: &[(String, String)]) -> Result<ExecChild, String> {
    let (mut cmd, program) = match &plan.command {
        ExecCommand::Argv(command) => {
            let (program, args) = command
                .split_first()
                .ok_or("exec needs a command after --")?;
            let mut cmd = tokio::process::Command::new(program);
            cmd.args(args);
            (cmd, program.clone())
        }
        ExecCommand::Shell(script) => shell_child_command(script),
    };
    cmd.kill_on_drop(true);
    cmd.envs(env.iter().cloned());
    #[cfg(unix)]
    if own_process_group() {
        cmd.process_group(0);
    }
    #[cfg(not(windows))]
    {
        cmd.spawn()
            .map_err(|e| format!("cannot start {program}: {e}"))
    }
    #[cfg(windows)]
    {
        let mut wrapped = TokioCommandWrap::from(cmd);
        wrapped.wrap(JobObject).wrap(KillOnDrop);
        wrapped
            .spawn()
            .map_err(|e| format!("cannot start {program}: {e}"))
    }
}

#[cfg(not(windows))]
fn child_id(child: &ExecChild) -> Option<u32> {
    child.id()
}

#[cfg(windows)]
fn child_id(child: &ExecChild) -> Option<u32> {
    child.id()
}

/// Sends `signal` to the command (`pid` as spawned: `Child::id` is gone once the child was
/// reaped, but its group may still hold a background job): to its process group when it
/// leads one, else to it.
#[cfg(not(windows))]
fn signal_child(pid: u32, signal: &str) {
    #[cfg(unix)]
    {
        let Ok(pid) = i32::try_from(pid) else {
            return;
        };
        let Some(pid) = rustix::process::Pid::from_raw(pid) else {
            return;
        };
        let signal = match signal {
            "-INT" => rustix::process::Signal::INT,
            "-TERM" => rustix::process::Signal::TERM,
            "-KILL" => rustix::process::Signal::KILL,
            _ => return,
        };
        if own_process_group() {
            let _ = rustix::process::kill_process_group(pid, signal);
        } else {
            let _ = rustix::process::kill_process(pid, signal);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (pid, signal);
    }
}

/// Waits for the command when there is one; never resolves otherwise.
async fn wait_child(child: Option<&mut ExecChild>) -> std::io::Result<std::process::ExitStatus> {
    match child {
        #[cfg(not(windows))]
        Some(child) => child.wait().await,
        // Waiting through JobObjectChild also waits for every descendant. Observe only the
        // command leader here, then terminate and drain the job after retaining its status.
        #[cfg(windows)]
        Some(child) => child.inner_mut().wait().await,
        None => std::future::pending().await,
    }
}

/// Removes descendants left behind by a command that has already exited. On Unix this only
/// addresses the process group fireemu created; an interactive child PID is never signalled
/// after it has been reaped. On Windows the stable Job Object handle avoids PID reuse entirely.
#[cfg(not(windows))]
fn sweep_child_tree(child: &mut ExecChild, pid: u32) {
    #[cfg(unix)]
    {
        let _ = child;
        if own_process_group() {
            signal_child(pid, "-KILL");
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (child, pid);
    }
}

#[cfg(windows)]
async fn sweep_child_tree(child: &mut ExecChild, pid: u32) {
    let _ = pid;
    let _ = child.start_kill();
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        Box::into_pin(child.wait()),
    )
    .await;
}

/// Stops the command after the supervisor received `signal` (`-INT` / `-TERM`): the signal
/// is forwarded with its identity (through `kill(1)`; the crate forbids unsafe code) unless
/// the terminal already delivered it to the command's own group, then SIGKILL to the whole
/// group after ten seconds. Returns the status the command reported.
#[cfg(not(windows))]
async fn stop_child(child: &mut ExecChild, pid: u32, signal: &str) -> i32 {
    let terminal_delivered = signal == "-INT" && !own_process_group();
    if !terminal_delivered {
        signal_child(pid, signal);
    }
    if let Ok(Ok(status)) =
        tokio::time::timeout(std::time::Duration::from_secs(10), child.wait()).await
    {
        if own_process_group() {
            signal_child(pid, "-KILL");
        }
        exit_code(status)
    } else {
        signal_child(pid, "-KILL");
        let _ = child.kill().await;
        137
    }
}

#[cfg(windows)]
async fn stop_child(child: &mut ExecChild, pid: u32, signal: &str) -> i32 {
    let _ = (pid, signal);
    let _ = child.start_kill();
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        Box::into_pin(child.wait()),
    )
    .await;
    137
}

/// The command's exit code, `128 + signal` when a signal ended it.
fn exit_code(status: std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt as _;
        if let Some(signal) = status.signal() {
            return 128 + signal;
        }
    }
    1
}

/// Wipes the default session's Pub/Sub project and recreates the resources the Functions
/// manifest owns.
///
/// Reprovisioning is not guaranteed to succeed. Topics are a daemon-wide budget that a
/// loopback gRPC client fills from any project, so the recreate can be refused with
/// `RESOURCE_EXHAUSTED` by state this session does not own. That refusal used to be an
/// `expect`, which panicked while both the publication gate and the Pub/Sub state lock were
/// held: both were poisoned and every later Pub/Sub request panicked on the poisoned lock, so
/// one reset took the service down for the life of the daemon. The reset is refused instead.
fn reset_function_pubsub_resources(
    pubsub: &Mutex<fireemu_core_pubsub::PubSubState>,
    project: &str,
    resources: &[functions::FunctionPubSubResource],
) -> Result<(), String> {
    let Ok(mut state) = pubsub.lock() else {
        return Err("the Pub/Sub state lock is poisoned".to_owned());
    };
    state.clear_project(project);
    functions::provision_function_pubsub_resources(&mut state, resources).map_err(|e| {
        format!("Functions Pub/Sub resources could not be reprovisioned after the reset: {e}")
    })
}

/// The process exit status fireemu reports for a child exit code.
///
/// A process exit status is one byte, but a child's reported code is not. Windows reports the
/// full 32-bit value that `ExitProcess` or a fatal NTSTATUS produced, and `std` hands it over
/// as a signed `i32`: `cmd /c exit -1` arrives as `-1`, an access violation as `-1073741819`
/// (0xC0000005), a Ctrl-C termination as `-1073741510` (0xC000013A). Truncating any of those
/// to a byte, or clamping them into `0..=255`, turns a crashed child into a success and lets a
/// CI job that trusts fireemu's exit code pass.
///
/// So only the codes that survive the byte intact are passed through. Every code outside
/// `0..=255` -- negative, or 256 and above -- becomes 1, the generic failure. Signal-terminated
/// children already arrive here as `128 + signal` from [`exit_code`] and pass through.
fn reportable_exit_code(code: i32) -> u8 {
    u8::try_from(code).unwrap_or(1)
}

fn load_rules(
    cfg: &RuntimeConfig,
    compilations: &mut RulesCompilationCache,
) -> Result<LoadedRules, String> {
    match &cfg.rules_file {
        Some(path) => {
            let source =
                std::fs::read_to_string(path).map_err(|e| format!("rules source {path}: {e}"))?;
            compilations
                .load(&source)
                .map_err(|e| format!("rules source {path} does not parse: {e}"))
        }
        None => Ok(LoadedRules::default()),
    }
}

struct LoadedStorageRules {
    registry: Arc<fireemu_adapter_http::storage::StorageRulesRegistry>,
    watched: Vec<(String, Arc<RulesetSlot>)>,
}

fn read_storage_rules(
    path: &str,
    compilations: &mut RulesCompilationCache,
) -> Result<LoadedRules, String> {
    let source =
        std::fs::read_to_string(path).map_err(|e| format!("storage rules source {path}: {e}"))?;
    compilations
        .load(&source)
        .map_err(|e| format!("storage rules source {path} does not parse: {e}"))
}

fn load_storage_rules(
    cfg: &RuntimeConfig,
    compilations: &mut RulesCompilationCache,
) -> Result<LoadedStorageRules, String> {
    let loaded = load_storage_rules_registry(cfg, compilations)?;
    loaded
        .registry
        .set_configured_buckets(cfg.storage_buckets.iter().cloned());
    loaded
        .registry
        .set_public_buckets(cfg.storage_public_buckets.iter().cloned());
    loaded
        .registry
        .set_default_buckets(cfg.storage_default_bucket);
    loaded
        .registry
        .set_undeclared_buckets(cfg.storage_undeclared_buckets);
    loaded
        .registry
        .set_bucket_cors(load_storage_cors(&cfg.storage_cors)?);
    loaded
        .registry
        .set_unlisted_buckets_cors_none(cfg.storage_cors_unlisted_none);
    loaded
        .registry
        .set_signer_keys(load_signer_keys(&cfg.storage_signed_url_keys)?);
    Ok(loaded)
}

/// The `storage.cors` rules, read as the server reads them (`parse_storage_cors` validated them).
fn load_storage_cors(
    cors: &std::collections::BTreeMap<String, serde_json::Value>,
) -> Result<
    std::collections::BTreeMap<String, fireemu_adapter_http::storage_cors::BucketCors>,
    String,
> {
    cors.iter()
        .map(|(bucket, rules)| {
            fireemu_adapter_http::storage_cors::BucketCors::from_json(rules)
                .map(|parsed| (bucket.clone(), parsed))
                .map_err(|e| format!("storage.cors[{bucket:?}] {e}"))
        })
        .collect()
}

/// Reads the files `storage.signedUrlKeys` names. A file that cannot be read or is not a usable
/// RSA key stops the start (fail closed); the message names the file, never its contents.
fn load_signer_keys(
    paths: &[String],
) -> Result<fireemu_adapter_http::storage_signature::SignerKeys, String> {
    use std::io::Read as _;
    let mut keys = fireemu_adapter_http::storage_signature::SignerKeys::default();
    for (index, path) in paths.iter().enumerate() {
        let limit = fireemu_adapter_http::storage_signature::MAX_KEY_FILE_BYTES as u64 + 1;
        let mut contents = Vec::new();
        std::fs::File::open(path)
            .and_then(|file| file.take(limit).read_to_end(&mut contents))
            .map_err(|e| format!("storage.signedUrlKeys[{index}] {path}: {}", e.kind()))?;
        keys.add_file_contents(&contents)
            .map_err(|e| format!("storage.signedUrlKeys[{index}] {path}: {e}"))?;
    }
    Ok(keys)
}

fn load_storage_rules_registry(
    cfg: &RuntimeConfig,
    compilations: &mut RulesCompilationCache,
) -> Result<LoadedStorageRules, String> {
    if cfg.storage_rules_by_target.is_empty() {
        let loaded = match &cfg.storage_rules_file {
            Some(path) => read_storage_rules(path, compilations)?,
            None => LoadedRules::default(),
        };
        let slot =
            Arc::new(RulesetSlot::new(loaded).with_lone_surrogates(cfg.profile.lone_surrogates()));
        let watched = cfg
            .storage_rules_file
            .iter()
            .map(|path| (path.clone(), slot.clone()))
            .collect();
        return Ok(LoadedStorageRules {
            registry: Arc::new(fireemu_adapter_http::storage::StorageRulesRegistry::global(
                slot,
            )),
            watched,
        });
    }
    if cfg.storage_buckets_by_target.len() != cfg.storage_rules_by_target.len() {
        return Err("Storage rules targets were not resolved through .firebaserc".to_owned());
    }
    let mut by_bucket = std::collections::BTreeMap::new();
    let mut watched = Vec::new();
    for (target, path) in &cfg.storage_rules_by_target {
        let slot = Arc::new(
            RulesetSlot::new(read_storage_rules(path, compilations)?)
                .with_lone_surrogates(cfg.profile.lone_surrogates()),
        );
        let buckets = cfg.storage_buckets_by_target.get(target).ok_or_else(|| {
            format!("Storage rules target {target:?} has no resolved bucket mapping")
        })?;
        for bucket in buckets {
            by_bucket.insert(bucket.clone(), slot.clone());
        }
        watched.push((path.clone(), slot));
    }
    Ok(LoadedStorageRules {
        registry: Arc::new(
            fireemu_adapter_http::storage::StorageRulesRegistry::per_bucket(by_bucket),
        ),
        watched,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct WatchedFileStamp {
    len: u64,
    modified_nanos: u128,
}

fn watched_file_stamp(path: &str) -> Result<WatchedFileStamp, String> {
    let metadata = std::fs::metadata(path).map_err(|e| format!("{path}: {e}"))?;
    let modified_nanos = metadata
        .modified()
        .ok()
        .and_then(|modified| modified.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |duration| duration.as_nanos());
    Ok(WatchedFileStamp {
        len: metadata.len(),
        modified_nanos,
    })
}

fn watched_file(path: &str) -> Result<(WatchedFileStamp, u64, Vec<u8>), String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let signature = bytes.iter().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
        hash.wrapping_mul(0x100_0000_01b3) ^ u64::from(*byte)
    });
    Ok((watched_file_stamp(path)?, signature, bytes))
}

fn watched_file_changed(
    observed_stamp: Option<WatchedFileStamp>,
    observed_signature: Option<u64>,
    candidate_stamp: WatchedFileStamp,
    candidate_signature: u64,
) -> bool {
    observed_stamp != Some(candidate_stamp) || observed_signature != Some(candidate_signature)
}

async fn watched_file_off_thread(path: &str) -> Result<(WatchedFileStamp, u64, Vec<u8>), String> {
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || watched_file(&path))
        .await
        .map_err(|error| format!("watch worker failed: {error}"))?
}

#[cfg(test)]
fn rules_reload_scan_counts() -> &'static Mutex<std::collections::BTreeMap<String, u64>> {
    static SCANS: std::sync::OnceLock<Mutex<std::collections::BTreeMap<String, u64>>> =
        std::sync::OnceLock::new();
    SCANS.get_or_init(|| Mutex::new(std::collections::BTreeMap::new()))
}

#[cfg(test)]
fn note_rules_reload_scan(path: &str) {
    if let Ok(mut scans) = rules_reload_scan_counts().lock() {
        *scans.entry(path.to_owned()).or_default() += 1;
    }
}

#[cfg(test)]
fn rules_reload_scan_count(path: &str) -> u64 {
    rules_reload_scan_counts()
        .lock()
        .ok()
        .and_then(|scans| scans.get(path).copied())
        .unwrap_or_default()
}

#[derive(Default)]
struct ReloadFailureTracker {
    last_error: Option<String>,
    retry_delay: std::time::Duration,
}

impl ReloadFailureTracker {
    const BASE: std::time::Duration = std::time::Duration::from_millis(750);

    fn delay(&self) -> std::time::Duration {
        self.retry_delay.max(Self::BASE)
    }

    fn failure(&mut self, reason: String) -> bool {
        let previous = self.last_error.replace(reason);
        self.retry_delay = if previous.is_some() {
            (self.delay() * 2).min(std::time::Duration::from_secs(8))
        } else {
            Self::BASE
        };
        previous != self.last_error
    }

    fn success(&mut self) {
        *self = Self::default();
    }
}

fn warn_reload_failure(
    tracker: &mut ReloadFailureTracker,
    context: &str,
    error: impl std::fmt::Display,
) {
    if tracker.failure(error.to_string()) {
        errln!("warning: {context}: {error}");
    }
}

fn start_rules_reload_supervisor(
    path: String,
    label: &'static str,
    rules: &Arc<RulesetSlot>,
    barrier: &Arc<fireemu_core_session::barrier::AdmissionBarrier>,
) {
    let weak = Arc::downgrade(rules);
    let barrier = barrier.clone();
    let initial = watched_file(&path).ok();
    let initial_differs = initial
        .as_ref()
        .and_then(|(_, _, bytes)| std::str::from_utf8(bytes).ok())
        .is_some_and(|source| {
            rules
                .snapshot()
                .ok()
                .and_then(|snapshot| snapshot.source.clone())
                .as_deref()
                != Some(source)
        });
    let mut observed_stamp = initial
        .as_ref()
        .map(|(stamp, _, _)| *stamp)
        .filter(|_| !initial_differs);
    let mut observed_signature = initial
        .as_ref()
        .map(|(_, signature, _)| *signature)
        .filter(|_| !initial_differs);
    tokio::spawn(async move {
        let reload_context = format!("{label} reload failed; keeping the last-known-good rules");
        let mut failures = ReloadFailureTracker::default();
        loop {
            tokio::time::sleep(failures.delay()).await;
            let Some(rules) = weak.upgrade() else {
                return;
            };
            let (candidate_stamp, candidate_signature, _) =
                match watched_file_off_thread(&path).await {
                    Ok(candidate) => candidate,
                    Err(reason) => {
                        warn_reload_failure(
                            &mut failures,
                            &format!("{label} reload scan failed"),
                            reason,
                        );
                        continue;
                    }
                };
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            let (stable_stamp, stable_signature, bytes) = match watched_file_off_thread(&path).await
            {
                Ok(candidate) => candidate,
                Err(error) => {
                    warn_reload_failure(&mut failures, &reload_context, error);
                    continue;
                }
            };
            if stable_stamp != candidate_stamp || stable_signature != candidate_signature {
                continue;
            }
            if !watched_file_changed(
                observed_stamp,
                observed_signature,
                stable_stamp,
                stable_signature,
            ) {
                failures.success();
                continue;
            }
            #[cfg(test)]
            note_rules_reload_scan(&path);
            observed_stamp = Some(stable_stamp);
            if observed_signature == Some(stable_signature) {
                failures.success();
                continue;
            }
            // Retry rejected content and detect restoration of the previous generation.
            observed_signature = None;
            let source = match String::from_utf8(bytes) {
                Ok(source) => source,
                Err(error) => {
                    warn_reload_failure(&mut failures, &reload_context, error);
                    continue;
                }
            };
            match LoadedRules::from_source(&source) {
                Ok(candidate) => {
                    let _admitted = barrier.admit();
                    match rules.replace_loaded(candidate) {
                        Ok(_) => {
                            observed_signature = Some(stable_signature);
                            failures.success();
                            errln!("note: reloaded {label} from {path}");
                        }
                        Err(error) => warn_reload_failure(&mut failures, &reload_context, error),
                    }
                }
                Err(error) => warn_reload_failure(&mut failures, &reload_context, error),
            }
        }
    });
}

/// The text indexes an index reload also replaces: those of `project` on an Enterprise
/// database (review S10).
#[derive(Debug, Clone)]
struct FileTextReload {
    project: String,
    production_exact: bool,
}

fn start_index_reload_supervisor(
    path: String,
    database: String,
    backend: &Arc<LocalBackend>,
    checks: control::IndexFileChecks,
    text: Option<FileTextReload>,
) {
    let weak = Arc::downgrade(backend);
    let text_reload = text;
    let initial = watched_file(&path).ok();
    let mut observed_stamp = initial.as_ref().map(|(stamp, _, _)| *stamp);
    let mut observed_signature = initial.as_ref().map(|(_, signature, _)| *signature);
    tokio::spawn(async move {
        let reload_context = "Firestore index reload failed; keeping the last-known-good indexes";
        let mut failures = ReloadFailureTracker::default();
        loop {
            tokio::time::sleep(failures.delay()).await;
            let Some(backend) = weak.upgrade() else {
                return;
            };
            let (candidate_stamp, candidate_signature, _) =
                match watched_file_off_thread(&path).await {
                    Ok(candidate) => candidate,
                    Err(reason) => {
                        warn_reload_failure(
                            &mut failures,
                            "Firestore index reload scan failed",
                            reason,
                        );
                        continue;
                    }
                };
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            let (stable_stamp, stable_signature, bytes) = match watched_file_off_thread(&path).await
            {
                Ok(candidate) => candidate,
                Err(error) => {
                    warn_reload_failure(&mut failures, reload_context, error);
                    continue;
                }
            };
            if stable_stamp != candidate_stamp || stable_signature != candidate_signature {
                continue;
            }
            if !watched_file_changed(
                observed_stamp,
                observed_signature,
                stable_stamp,
                stable_signature,
            ) {
                failures.success();
                continue;
            }
            let text = match String::from_utf8(bytes) {
                Ok(text) => text,
                Err(error) => {
                    warn_reload_failure(&mut failures, reload_context, error);
                    continue;
                }
            };
            match control::parse_index_file(&path, &text, checks) {
                Ok((indexes, ttl_policies, mut notes)) => {
                    match reload_file_text_indexes(
                        &backend,
                        text_reload.as_ref(),
                        &database,
                        &path,
                        &text,
                    ) {
                        Ok(text_notes) => notes.extend(text_notes),
                        Err(error) => {
                            warn_reload_failure(&mut failures, reload_context, error);
                            continue;
                        }
                    }
                    if backend.replace_database_indexes(&database, indexes) {
                        backend.replace_shared_ttl_catalog(&database, ttl_policies);
                        failures.success();
                        observed_stamp = Some(stable_stamp);
                        observed_signature = Some(stable_signature);
                        errln!("note: reloaded Firestore indexes for {database} from {path}");
                        for note in notes {
                            errln!("note: {note}");
                        }
                    } else {
                        warn_reload_failure(
                            &mut failures,
                            reload_context,
                            "index catalog lock poisoned",
                        );
                    }
                }
                Err(error) => warn_reload_failure(&mut failures, reload_context, error),
            }
        }
    });
}

/// The text indexes an index reload replaces: only an Enterprise database has any.
fn file_text_reload(cfg: &RuntimeConfig) -> Option<FileTextReload> {
    (cfg.edition == fireemu_core_types::edition::FirestoreEdition::Enterprise).then(|| {
        FileTextReload {
            project: cfg.auth_project.clone(),
            production_exact: cfg.production_exact,
        }
    })
}

/// Replaces the reloaded file's text indexes in the attached catalog, under its lock, and
/// returns the notes for the entries it skipped. Without a text reload or a catalog there is
/// nothing to replace.
fn reload_file_text_indexes(
    backend: &LocalBackend,
    text: Option<&FileTextReload>,
    database: &str,
    path: &str,
    body: &str,
) -> Result<Vec<String>, String> {
    let (Some(text), Some(catalog)) = (text, backend.text_index_catalog()) else {
        return Ok(Vec::new());
    };
    let mut catalog = catalog
        .lock()
        .map_err(|_| "text index catalog lock poisoned".to_owned())?;
    let (changed, mut notes) = control::replace_file_text_indexes(
        &mut catalog,
        &text.project,
        database,
        path,
        body,
        text.production_exact,
    )?;
    if changed {
        notes.push(format!("{path}: text indexes for {database} replaced"));
    }
    Ok(notes)
}

fn start_firestore_config_reload_supervisors(
    cfg: &RuntimeConfig,
    starts: &plan::ServiceStarts,
    backend: &Arc<LocalBackend>,
    rules: &Arc<RulesetSlot>,
    database_rules: &std::collections::BTreeMap<String, Arc<RulesetSlot>>,
    storage_rules: &LoadedStorageRules,
    barrier: &Arc<fireemu_core_session::barrier::AdmissionBarrier>,
) {
    if starts.firestore {
        for (database, files) in &cfg.firestore_databases {
            if let Some(path) = &files.rules {
                let slot = if database == fireemu_core_types::ids::DatabaseId::DEFAULT {
                    Some(rules)
                } else {
                    database_rules.get(database)
                };
                if let Some(slot) = slot {
                    start_rules_reload_supervisor(path.clone(), "Firestore rules", slot, barrier);
                }
            }
        }
        if cfg.firestore_databases.is_empty() {
            if let Some(path) = &cfg.rules_file {
                start_rules_reload_supervisor(path.clone(), "Firestore rules", rules, barrier);
            }
        }
    }
    for (path, slot) in &storage_rules.watched {
        start_rules_reload_supervisor(path.clone(), "Storage rules", slot, barrier);
    }
    if starts.firestore {
        let checks = cfg.index_file_checks();
        let text = file_text_reload(cfg);
        for (database, files) in &cfg.firestore_databases {
            if let Some(path) = &files.indexes {
                start_index_reload_supervisor(
                    path.clone(),
                    database.clone(),
                    backend,
                    checks,
                    text.clone(),
                );
            }
        }
        if cfg.firestore_databases.is_empty() {
            if let Some(path) = &cfg.index_file {
                start_index_reload_supervisor(
                    path.clone(),
                    fireemu_core_types::ids::DatabaseId::DEFAULT.to_owned(),
                    backend,
                    checks,
                    text,
                );
            }
        }
    }
}

fn spill_root() -> std::path::PathBuf {
    std::env::temp_dir().join("fireemu")
}

/// Releases this process's spill directory at shutdown. The Storage state also lives on in the
/// managed-storage bridge held by the Firestore backend, so dropping the daemon's handle alone does
/// not remove the directory; clearing the store's spill configuration drops its owner handle.
pub(crate) fn release_storage_spill(storage: &fireemu_adapter_http::storage::StorageState) {
    if let Ok(mut store) = storage.store.lock() {
        store.set_spill(None);
    }
}

#[allow(clippy::too_many_arguments)]
fn storage_state(
    cfg: &RuntimeConfig,
    spill_root: &std::path::Path,
    clock: &Arc<Mutex<VirtualClock>>,
    registry: &Arc<fireemu_core_auth::store::AuthRegistry>,
    tenancy: &fireemu_core_session::tenancy::SharedTenancy,
    storage_rules: &Arc<fireemu_adapter_http::storage::StorageRulesRegistry>,
    events: Option<fireemu_adapter_http::storage::StorageEventSink>,
    backend: &Arc<LocalBackend>,
    faults: &fireemu_core_session::fault::SharedFaultRegistry,
    clock_observer: Option<Arc<dyn Fn() + Send + Sync>>,
    app_check_policy: Option<Arc<fireemu_core_app_check::ServiceAdmission>>,
    admin_capability: String,
    control_token: String,
) -> Result<Arc<fireemu_adapter_http::storage::StorageState>, String> {
    let parent = fireemu_adapter_grpc::decode::Parent {
        project: fireemu_core_types::ids::ProjectId::try_new(cfg.auth_project.clone())
            .map_err(|e| format!("project id: {e}"))?,
        database: fireemu_core_types::ids::DatabaseId::try_new(
            fireemu_core_types::ids::DatabaseId::DEFAULT,
        )
        .map_err(|e| format!("database id: {e}"))?,
        document: None,
    };
    let spill = cfg
        .storage_spill_object_bytes
        .map(|threshold| {
            fireemu_core_storage::spill::ProcessSpill::create(spill_root)
                .map(|process| (process.spill_dir(), threshold))
                .map_err(|error| format!("cannot create Storage spill directory: {error}"))
        })
        .transpose()?;
    let state = Arc::new(fireemu_adapter_http::storage::StorageState {
        store: Mutex::new(fireemu_core_storage::store::StorageState::new(
            cfg.seed ^ 0x57,
        )),
        clock: clock.clone(),
        auth: registry.clone(),
        tenancy: Some(tenancy.clone()),
        rules: storage_rules.clone(),
        project: cfg.auth_project.clone(),
        events,
        barrier: Some(backend.barrier()),
        firestore: Some(Arc::new(fireemu_adapter_grpc::rules::LatestReader {
            backend: backend.clone(),
            parent,
        })),
        faults: Some(faults.clone()),
        clock_observer,
        app_check_policy,
        admin_capability: Some(admin_capability),
        server_requests: cfg.app_check.storage_server_requests,
        caller_times: cfg.caller_times,
        token_acceptance: cfg.token_acceptance,
        allow_unsigned_id_tokens: cfg.auth_allow_unsigned_id_tokens,
        allow_cross_project_id_tokens: cfg.auth_allow_cross_project_id_tokens,
        control_token: Some(control_token),
    });
    {
        let mut store = state
            .store
            .lock()
            .map_err(|_| "the Storage store lock is poisoned".to_owned())?;
        store.set_stored_bytes_limit(cfg.storage_max_stored_bytes);
        store.set_spill(spill);
        store.set_max_object_bytes(cfg.storage_max_object_bytes);
    }
    Ok(state)
}

/// The listeners `--only` asked for.
///
/// A service that was not selected binds nothing at all: its port stays free for whatever
/// else wants it, and no client can reach a product the run did not ask for. The control
/// listener is the exception and is always bound, because the control API, the App Check
/// exchange and the Emulator UI's API live on it and none of them is an emulated product.
/// When `auth` is selected the two are the same socket, so `--http-port` still names the
/// Identity Toolkit; when it is not, the control plane moves to an ephemeral port (printed
/// in the banner and exported as `FIREEMU_CONTROL_URL`) and the configured Auth port is
/// left alone.
struct Listeners {
    firestore: Option<tokio::net::TcpListener>,
    /// The Identity Toolkit + control socket, or the control-only one.
    control: tokio::net::TcpListener,
    /// Whether `control` also serves the Identity Toolkit.
    auth_selected: bool,
    storage: Option<tokio::net::TcpListener>,
    functions: Option<tokio::net::TcpListener>,
    hosting: Vec<tokio::net::TcpListener>,
    eventarc: Option<tokio::net::TcpListener>,
    tasks: Option<tokio::net::TcpListener>,
    pubsub: Option<tokio::net::TcpListener>,
    database: Option<tokio::net::TcpListener>,
    hub: Option<tokio::net::TcpListener>,
    /// The Logging emulator WebSocket, when its port could be bound. Best effort like the Hub
    /// and UI: it is not a `--only` service, so it is attempted on every run unless disabled.
    logging: Option<tokio::net::TcpListener>,
}

async fn bind_listener(addr: &str) -> Result<tokio::net::TcpListener, String> {
    tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|error| format!("bind {addr}: {error}"))
}

async fn bind_service_listener(
    service: &str,
    addr: &str,
    project: &str,
) -> Result<tokio::net::TcpListener, String> {
    tokio::net::TcpListener::bind(addr).await.map_err(|error| {
        if error.kind() == std::io::ErrorKind::AddrInUse {
            let locator_path = hub::Locator::path_for(project);
            if let Some(pid) = hub::live_fireemu_pid(&locator_path) {
                return format!(
                    "bind {addr} ({service}): {error} — another fireemu suite for project {project:?} is already running (pid {pid}); stop it, pass a different port, or run `fireemu env` / `fireemu exec --attach`"
                );
            }
            return format!(
                "bind {addr} ({service}): {error} — port is already in use by another process"
            );
        }
        format!("bind {addr}: {error}")
    })
}

/// Which configured address slot to exclude when collecting other services' ports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConfiguredPort {
    Firestore,
    Auth,
    Storage,
    Functions,
    Hosting,
    Eventarc,
    Tasks,
    Pubsub,
    Database,
    Hub,
    Ui,
    Logging,
}

/// The ports every configured address names (optionally excluding one service's own slot),
/// whether or not the product is selected.
pub(crate) fn configured_ports_excluding(
    cfg: &RuntimeConfig,
    exclude: Option<ConfiguredPort>,
) -> Vec<u16> {
    [
        (ConfiguredPort::Firestore, &cfg.firestore_addr),
        (ConfiguredPort::Auth, &cfg.http_addr),
        (ConfiguredPort::Storage, &cfg.storage_addr),
        (ConfiguredPort::Functions, &cfg.functions_addr),
        (ConfiguredPort::Hosting, &cfg.hosting_addr),
        (ConfiguredPort::Eventarc, &cfg.eventarc_addr),
        (ConfiguredPort::Tasks, &cfg.tasks_addr),
        (ConfiguredPort::Pubsub, &cfg.pubsub_addr),
        (ConfiguredPort::Database, &cfg.database_addr),
        (ConfiguredPort::Hub, &cfg.hub_addr),
        (ConfiguredPort::Ui, &cfg.ui_addr),
        (ConfiguredPort::Logging, &cfg.logging_addr),
    ]
    .into_iter()
    .filter(|(slot, _)| exclude != Some(*slot))
    .filter_map(|(_, addr)| addr.rsplit_once(':')?.1.parse::<u16>().ok())
    .filter(|port| *port != 0)
    .collect()
}

/// The ports every configured address names, whether or not the product is selected.
fn configured_ports(cfg: &RuntimeConfig) -> Vec<u16> {
    configured_ports_excluding(cfg, None)
}

/// How the kernel picks an ephemeral port; a test swaps it to force a collision.
pub(crate) type EphemeralPick = fn(&str) -> std::io::Result<std::net::TcpListener>;

fn kernel_pick(addr: &str) -> std::io::Result<std::net::TcpListener> {
    std::net::TcpListener::bind(addr)
}

/// Binds `addr` (port 0 asked of the kernel) on a port no configured address names. The
/// kernel hands out ephemeral ports at random, and Linux prefers the lower half of the range
/// (about 7000 ports) for a `SO_REUSEADDR` listener, so a port the user configured for a product that is not
/// running, or one a selected product has yet to bind, is taken often enough to matter: the
/// unselected product would then be listening, or the selected one would fail to bind. Every
/// rejected listener is held until a usable one is found, so the kernel cannot offer it again.
pub(crate) fn bind_ephemeral_avoiding(
    addr: &str,
    avoid: &[u16],
    pick: EphemeralPick,
) -> Result<tokio::net::TcpListener, String> {
    let mut rejected = Vec::new();
    for _ in 0..256 {
        let listener = pick(addr).map_err(|error| format!("bind {addr}: {error}"))?;
        let port = listener
            .local_addr()
            .map_err(|error| format!("bind {addr}: {error}"))?
            .port();
        if avoid.contains(&port) {
            rejected.push(listener);
            continue;
        }
        listener
            .set_nonblocking(true)
            .map_err(|error| format!("bind {addr}: {error}"))?;
        return tokio::net::TcpListener::from_std(listener)
            .map_err(|error| format!("bind {addr}: {error}"));
    }
    Err(format!(
        "bind {addr}: every ephemeral port offered was a configured one"
    ))
}

async fn bind_relocatable_listener(
    addr: &str,
    explicit: bool,
    service: &'static str,
    avoid: &[u16],
) -> Result<tokio::net::TcpListener, String> {
    if explicit || addr.ends_with(":0") {
        return bind_listener(addr).await;
    }
    let (host, port) = addr
        .rsplit_once(':')
        .and_then(|(host, port)| port.parse::<u16>().ok().map(|port| (host, port)))
        .ok_or_else(|| format!("bind {addr}: invalid address"))?;
    for candidate in (port..=u16::MAX).filter(|candidate| !avoid.contains(candidate)) {
        let candidate_addr = format!("{host}:{candidate}");
        match tokio::net::TcpListener::bind(&candidate_addr).await {
            Ok(listener) => {
                if candidate != port {
                    errln!(
                        "warning: {service} unable to start on port {port}, starting on {candidate} instead"
                    );
                }
                return Ok(listener);
            }
            Err(_) if candidate < u16::MAX => {}
            Err(error) => return Err(format!("bind {candidate_addr}: {error}")),
        }
    }
    Err(format!(
        "could not find an open {service} port in {port}-65535"
    ))
}

/// firebase-tools 15.28.2 moves a default Hosting port up and never onto 5001.
async fn bind_hosting(
    cfg: &RuntimeConfig,
    only: &Selection,
) -> Result<Vec<tokio::net::TcpListener>, String> {
    bind_hosting_with(cfg, only, kernel_pick).await
}

async fn bind_hosting_with(
    cfg: &RuntimeConfig,
    only: &Selection,
    pick: EphemeralPick,
) -> Result<Vec<tokio::net::TcpListener>, String> {
    if !plan::hosting_starts(cfg, only)? {
        return Ok(Vec::new());
    }
    let configs = cfg.hosting.as_deref().unwrap_or_default();
    let mut primary_avoid = configured_ports_excluding(cfg, Some(ConfiguredPort::Hosting));
    primary_avoid.push(5001);
    let first = bind_relocatable_listener(
        &cfg.hosting_addr,
        cfg.hosting_addr_explicit,
        "Hosting emulator",
        &primary_avoid,
    )
    .await?;
    let primary_port = first
        .local_addr()
        .map_err(|error| error.to_string())?
        .port();
    let mut listeners = vec![first];
    let (host, configured_port) = cfg
        .hosting_addr
        .rsplit_once(':')
        .and_then(|(host, port)| port.parse::<u16>().ok().map(|port| (host, port)))
        .ok_or_else(|| format!("bind {}: invalid address", cfg.hosting_addr))?;
    for index in 1..configs.len() {
        let first_candidate = if configured_port == 0 {
            0
        } else {
            u16::try_from(usize::from(primary_port) + 4 + index)
                .map_err(|_| "no available Hosting site port after configured port".to_owned())?
        };
        let mut bound = None;
        let mut avoided = configured_ports(cfg);
        avoided.extend(
            listeners
                .iter()
                .filter_map(|listener| listener.local_addr().ok().map(|addr| addr.port())),
        );
        for candidate in first_candidate..=u16::MAX {
            if candidate == 5001
                || candidate != 0 && avoided.contains(&candidate)
                || listeners.iter().any(|listener| {
                    listener
                        .local_addr()
                        .is_ok_and(|addr| addr.port() == candidate)
                })
            {
                continue;
            }
            if candidate == 0 {
                match bind_ephemeral_avoiding(&format!("{host}:0"), &avoided, pick) {
                    Ok(listener) => {
                        bound = Some(listener);
                        break;
                    }
                    Err(error) => return Err(error),
                }
            }
            let address = format!("{host}:{candidate}");
            if candidate == 0 {
                continue;
            }
            match tokio::net::TcpListener::bind(&address).await {
                Ok(listener) => {
                    bound = Some(listener);
                    break;
                }
                Err(error)
                    if candidate < u16::MAX && error.kind() == std::io::ErrorKind::AddrInUse => {}
                Err(error) => return Err(format!("bind {address}: {error}")),
            }
        }
        listeners.push(bound.ok_or_else(|| "could not find an open Hosting site port".to_owned())?);
    }
    Ok(listeners)
}

async fn bind_listeners(cfg: &RuntimeConfig, only: &Selection) -> Result<Listeners, String> {
    bind_listeners_with(cfg, only, kernel_pick).await
}

async fn bind_logging_listener(
    cfg: &RuntimeConfig,
) -> Result<Option<tokio::net::TcpListener>, String> {
    if !cfg.logging_enabled {
        return Ok(None);
    }
    if cfg.logging_auto_port {
        return tokio::net::TcpListener::bind(&cfg.logging_addr)
            .await
            .map(Some)
            .map_err(|e| format!("cannot bind {}: {e}", cfg.logging_addr));
    }
    bind_best_effort(&cfg.logging_addr, cfg.logging_addr_explicit).await
}

async fn bind_listeners_with(
    cfg: &RuntimeConfig,
    only: &Selection,
    pick: EphemeralPick,
) -> Result<Listeners, String> {
    let configured = configured_ports(cfg);
    // Which products start is decided once, by the code `--plan` reports from.
    let starts = plan::ServiceStarts::resolve(cfg, only)?;
    // Every product listener reads the DNS-rebinding `Host` policy per request; it is in place
    // before the first listener exists.
    let host_policy = cfg.host_policy();
    for warning in host_policy.warnings() {
        errln!("{warning}");
    }
    fireemu_core_session::host_guard::install(host_policy);
    // An explicit Hub address wins over every port-zero listener. The default remains late
    // and best effort: a selected product configured on 4400 must win and disable discovery.
    let prebound_hub = if cfg.hub_addr_explicit {
        if cfg.hub_auto_port {
            Some(bind_ephemeral_avoiding(&cfg.hub_addr, &configured, pick)?)
        } else {
            hub::bind(&cfg.hub_addr, true).await?
        }
    } else {
        None
    };
    let firestore = if starts.firestore {
        Some(bind_service_listener("firestore", &cfg.firestore_addr, &cfg.auth_project).await?)
    } else {
        None
    };
    let control = if starts.auth {
        bind_service_listener("auth", &cfg.http_addr, &cfg.auth_project).await?
    } else {
        // Loopback, ephemeral: the configured Auth port belongs to whoever wants it.
        bind_ephemeral_avoiding("127.0.0.1:0", &configured, pick)?
    };
    let storage = if starts.storage {
        Some(bind_service_listener("storage", &cfg.storage_addr, &cfg.auth_project).await?)
    } else {
        None
    };
    let hosting = bind_hosting(cfg, only).await?;
    let functions = if starts.functions {
        Some(bind_service_listener("functions", &cfg.functions_addr, &cfg.auth_project).await?)
    } else {
        None
    };
    // The pinned Firebase CLI starts both support emulators whenever a Functions backend is
    // loaded, even if `--only` did not name them. Naming either one without Functions is an
    // accepted no-op and binds neither listener.
    let eventarc = if starts.eventarc {
        let avoid = configured_ports_excluding(cfg, Some(ConfiguredPort::Eventarc));
        Some(
            bind_relocatable_listener(
                &cfg.eventarc_addr,
                cfg.eventarc_addr_explicit,
                "Eventarc emulator",
                &avoid,
            )
            .await?,
        )
    } else {
        None
    };
    let tasks = if starts.tasks {
        let avoid = configured_ports_excluding(cfg, Some(ConfiguredPort::Tasks));
        Some(
            bind_relocatable_listener(
                &cfg.tasks_addr,
                cfg.tasks_addr_explicit,
                "Cloud Tasks emulator",
                &avoid,
            )
            .await?,
        )
    } else {
        None
    };
    // Like the official suite, Pub/Sub starts only when it was configured or explicitly asked
    // for, rather than binding port 8085 on every run.
    let pubsub = if starts.pubsub {
        Some(bind_service_listener("pubsub", &cfg.pubsub_addr, &cfg.auth_project).await?)
    } else {
        None
    };
    // The Realtime Database follows the same rule as Pub/Sub: configured or asked for.
    let database = if starts.database {
        Some(bind_service_listener("database", &cfg.database_addr, &cfg.auth_project).await?)
    } else {
        None
    };
    let hub = if cfg.hub_addr_explicit {
        prebound_hub
    } else {
        hub::bind(&cfg.hub_addr, false).await?
    };
    // The Logging emulator is not a `--only` service (the official suite configures it through
    // `emulators.logging`), so it is bound on every run unless it was turned off. Best effort
    // like the Hub and UI: a busy default port only disables it, a busy explicit one is an error.
    let logging = bind_logging_listener(cfg).await?;
    Ok(Listeners {
        firestore,
        control,
        auth_selected: starts.auth,
        storage,
        functions,
        hosting,
        eventarc,
        tasks,
        pubsub,
        database,
        hub,
        logging,
    })
}

/// Binds a best-effort loopback listener: `port 0` is off, a busy default only disables the
/// service, and a busy explicit port is an error. Mirrors `hub::bind`.
async fn bind_best_effort(
    addr: &str,
    explicit: bool,
) -> Result<Option<tokio::net::TcpListener>, String> {
    let port = addr
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok());
    if port == Some(0) {
        return Ok(None);
    }
    match tokio::net::TcpListener::bind(addr).await {
        Ok(listener) => Ok(Some(listener)),
        Err(e) if explicit => Err(format!("bind {addr}: {e}")),
        Err(_) => Ok(None),
    }
}

/// The entries `GET /emulators` publishes: every service that actually bound a listener,
/// plus the Hub and the UI, under their official names. An unselected service is absent, so
/// a discovery client is told the truth about what is running.
fn hub_emulators(addrs: &BoundAddrs) -> Vec<hub::EmulatorInfo> {
    let pid = std::process::id();
    [
        ("firestore", addrs.firestore),
        ("auth", addrs.auth),
        ("storage", addrs.storage),
        ("functions", addrs.functions),
        ("hosting", addrs.hosting),
        ("eventarc", addrs.eventarc),
        ("tasks", addrs.tasks),
        ("pubsub", addrs.pubsub),
        ("database", addrs.database),
        ("hub", addrs.hub),
        ("ui", addrs.ui),
        ("logging", addrs.logging),
    ]
    .into_iter()
    .filter_map(|(name, addr)| {
        addr.map(|addr| hub::EmulatorInfo {
            name,
            addr,
            pid,
            reserved_ports: (name == "hosting" && addrs.hosting_sites.len() > 1).then(|| {
                addrs
                    .hosting_sites
                    .iter()
                    .skip(1)
                    .map(std::net::SocketAddr::port)
                    .collect()
            }),
        })
    })
    .collect()
}

/// Milliseconds since the Unix epoch on the daemon's virtual clock, for `EmulatorLog`
/// timestamps. Using the virtual clock (not the wall clock) keeps the log frames deterministic
/// under a pinned `daemon.clockStart`, so tests over the stream are stable.
fn clock_millis(clock: &Arc<Mutex<VirtualClock>>) -> i64 {
    use fireemu_core_types::determinism::Clock as _;
    let nanos = clock.lock().map_or(0, |c| c.now().as_nanos());
    i64::try_from(nanos / 1_000_000).unwrap_or(i64::MAX)
}

/// What the start banner says about dead-letter forwarding under the strict profile.
fn dead_letter_banner(cfg: &RuntimeConfig) -> String {
    match cfg.pubsub_dead_letter_authorization {
        config::DeadLetterAuthorization::Implicit => "forwarded without grants (pubsub.deadLetterAuthorization \"implicit\"); productionExact requires them".to_owned(),
        config::DeadLetterAuthorization::Iam => format!(
            "forwarded after roles/pubsub.subscriber on the source subscription and roles/pubsub.publisher on the dead-letter topic are granted to serviceAccount:service-{}@gcp-sa-pubsub.iam.gserviceaccount.com",
            pubsub_project_numbers(cfg)
                .get(&cfg.auth_project)
                .map_or("<project number>", String::as_str)
        ),
    }
}

/// The project numbers Pub/Sub derives its service agents from: the configured ones, and under
/// `pubsub.deadLetterAuthorization = "iam"` one for the default project when none is configured
/// (`daemon.authProjectNumbers`, else the number a local project gets elsewhere), so production's
/// grants can be written out by name.
fn pubsub_project_numbers(cfg: &RuntimeConfig) -> std::collections::BTreeMap<String, String> {
    let mut numbers = cfg.pubsub_project_numbers.clone();
    if cfg.pubsub_dead_letter_authorization == config::DeadLetterAuthorization::Iam
        && !numbers.contains_key(&cfg.auth_project)
    {
        let number = cfg
            .auth_project_numbers
            .get(&cfg.auth_project)
            .copied()
            .unwrap_or_else(|| {
                fireemu_adapter_functions::eventarc_channels::project_number(&cfg.auth_project)
            });
        numbers.insert(cfg.auth_project.clone(), number.to_string());
    }
    numbers
}

/// What a Realtime Database instance without rules allows, and why: `database.defaultAccess`
/// and where its value came from.
pub fn database_access(cfg: &RuntimeConfig) -> String {
    let source = cfg
        .development_defaults
        .iter()
        .find(|entry| entry["key"] == "database.defaultAccess")
        .and_then(|entry| entry["source"].as_str())
        .unwrap_or("default");
    match cfg.database_default_access {
        config::DatabaseDefaultAccess::Open => {
            format!("every request is allowed (database.defaultAccess = open, {source})")
        }
        config::DatabaseDefaultAccess::Locked => format!(
            "only the owner credential reads and writes (database.defaultAccess = locked, {source})"
        ),
    }
}

/// The rules files and their instances, then what the instances without rules allow.
fn database_rules_line(cfg: &RuntimeConfig) -> String {
    if cfg.database_rules_resolved.is_empty() {
        return format!("none in firebase.json, so {}", database_access(cfg));
    }
    let files: Vec<String> = cfg
        .database_rules_resolved
        .iter()
        .map(|(instance, file)| format!("{instance} <- {file}"))
        .collect();
    format!(
        "{}; another instance: {}",
        files.join(", "),
        database_access(cfg)
    )
}

/// The banner lines of the Realtime Database: where it listens, the rules files and their
/// instances, and what an instance without rules allows.
fn print_database_lines(cfg: &RuntimeConfig, addrs: &BoundAddrs) {
    match addrs.database {
        Some(a) => {
            outln!("  database:         {a}   FIREBASE_DATABASE_EMULATOR_HOST={a}");
            outln!("  database rules:   {}", database_rules_line(cfg));
        }
        None => outln!(
            "  database:         not started (configure emulators.database / --database-port, or --only database)"
        ),
    }
}

pub(crate) fn hub_disabled_by_config(cfg: &RuntimeConfig) -> bool {
    cfg.hub_addr_explicit
        && !cfg.hub_auto_port
        && cfg
            .hub_addr
            .rsplit_once(':')
            .and_then(|(_, port)| port.parse::<u16>().ok())
            == Some(0)
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
fn print_banner(
    cfg: &RuntimeConfig,
    verb: &str,
    config_origin: &str,
    addrs: &BoundAddrs,
    only: &Selection,
    verbosity: Verbosity,
    write_missing_indexes: Option<&MissingIndexesOutput>,
    functions_runtime: Option<&fireemu_adapter_functions::runtime::FunctionsRuntime>,
) {
    outln!("fireemu {verb} (v{})", env!("CARGO_PKG_VERSION"));
    outln!("  config:           {config_origin}");
    if !only.hosting {
        outln!("  hosting:          not selected by --only (nothing is bound)");
    } else if let Some(sites) = &cfg.hosting {
        for (site, addr) in sites.iter().zip(&addrs.hosting_sites) {
            let name = site
                .site()
                .map_or_else(|| "hosting".to_owned(), |site| format!("hosting[{site}]"));
            outln!("  {name} (HTTP):     http://{addr}/");
        }
    } else {
        outln!("  hosting:          not configured (hosting.public in firebase.json)");
    }
    match addrs.firestore {
        Some(a) => outln!("  firestore (gRPC + REST): {a}   FIRESTORE_EMULATOR_HOST={a}"),
        None => outln!("  firestore:        not selected by --only (nothing is bound)"),
    }
    match addrs.auth {
        Some(a) => {
            outln!("  auth (REST):      {a}   FIREBASE_AUTH_EMULATOR_HOST={a}");
            if let Some(note) = daemon::custom_token_signer_note(cfg) {
                outln!("{note}");
            }
            if let Some(note) = daemon::idp_assertion_note(cfg) {
                outln!("{note}");
            }
        }
        None => outln!("  auth:             not selected by --only (nothing is bound)"),
    }
    match addrs.storage {
        Some(a) => {
            outln!(
                "  storage (HTTP):   {a}   FIREBASE_STORAGE_EMULATOR_HOST={a}   STORAGE_EMULATOR_HOST=http://{a}"
            );
            // A run with no ruleset denies every end-user request, as production's default
            // rules do, except that the emulator profile gives a `demo-*` project the official
            // emulator's default open rules; say so, because the configuration that reaches it
            // is an omission. The banner names the default project's state: a bucket owned by
            // another registered project is decided per request by that project's name.
            if cfg.storage_rules_file.is_none() && cfg.storage_rules_by_target.is_empty() {
                if cfg.profile == config::CompatibilityProfile::Emulator
                    && cfg.auth_project.starts_with("demo-")
                {
                    outln!(
                        "  storage rules:    none loaded, so the official emulator's open rules apply to this demo project and every request is allowed; set storage.rules in firebase.json to enforce rules"
                    );
                } else if cfg.profile == config::CompatibilityProfile::Strict {
                    outln!(
                        "  storage rules:    none loaded, so every end-user request is refused with production's 400 \"bucket has not been set up\" answer; set storage.rules in firebase.json or fireemu.toml (the owner credential and the JSON API are unaffected)"
                    );
                } else {
                    outln!(
                        "  storage rules:    none loaded, so every end-user request is denied with 403; set storage.rules in firebase.json or fireemu.toml (the owner credential and the JSON API are unaffected)"
                    );
                }
            } else if let Some(path) = &cfg.storage_rules_file {
                outln!("  storage rules:    enforced from {path}");
            } else if !cfg.storage_rules_by_target.is_empty() {
                let mut targets: Vec<String> = cfg
                    .storage_rules_by_target
                    .iter()
                    .map(|(target, path)| format!("{target} -> {path}"))
                    .collect();
                targets.sort();
                outln!("  storage rules:    enforced ({})", targets.join(", "));
            }
        }
        None => outln!("  storage:          not selected by --only (nothing is bound)"),
    }
    match addrs.functions {
        Some(addr) => {
            outln!(
                "  functions (HTTP): {addr}   (source: {})",
                cfg.functions_source.as_deref().unwrap_or("")
            );
            if let Some(runtime) = functions_runtime {
                for function in &runtime.manifest().functions {
                    if matches!(
                        function.trigger,
                        fireemu_core_functions::manifest::Trigger::Http { .. }
                    ) {
                        outln!(
                            "  function URL: http://{addr}/{}/{}/{}",
                            runtime.project(),
                            function.region,
                            function.name
                        );
                    }
                }
            }
        }
        None if !only.functions => {
            outln!("  functions:        not selected by --only (nothing is bound)");
        }
        None => {
            outln!("  functions:        not configured (functions.source or --functions <dir>)");
        }
    }
    match addrs.eventarc {
        Some(a) => outln!("  eventarc (HTTP):  {a}   CLOUD_EVENTARC_EMULATOR_HOST=http://{a}"),
        None => outln!("  eventarc:         not started (requires a Functions codebase)"),
    }
    match addrs.tasks {
        Some(a) => outln!("  tasks (HTTP):     {a}   CLOUD_TASKS_EMULATOR_HOST={a}"),
        None => outln!("  tasks:            not started (requires a Functions codebase)"),
    }
    match addrs.pubsub {
        Some(a) => {
            outln!("  pubsub (gRPC):    {a}   PUBSUB_EMULATOR_HOST={a}");
            if cfg.profile == config::CompatibilityProfile::Strict {
                outln!("  dead letters:     {}", dead_letter_banner(cfg));
            }
        }
        None => outln!(
            "  pubsub:           not started (configure emulators.pubsub / --pubsub-port, or --only pubsub)"
        ),
    }
    print_database_lines(cfg, addrs);
    match addrs.hub {
        Some(a) => outln!(
            "  emulator hub:     {a}   FIREBASE_EMULATOR_HUB={a}   (GET /emulators discovers the suite)"
        ),
        None if hub_disabled_by_config(cfg) => outln!(
            "  emulator hub:     disabled (emulators.hub / daemon.hubPort / --hub-port set to 0)"
        ),
        None => outln!(
            "  emulator hub:     disabled (cannot bind {}; choose one with --hub-port <n>)",
            cfg.hub_addr
        ),
    }
    match addrs.logging {
        Some(a) => outln!(
            "  logging (WS):     {a}   FIREBASE_LOGGING_EMULATOR_HOST={a}   (EmulatorLog stream)"
        ),
        None if !cfg.logging_enabled => outln!(
            "  logging:          disabled (emulators.logging / daemon.loggingPort / --logging-port set to 0)"
        ),
        None => outln!(
            "  logging:          disabled (cannot bind {}; choose one with --logging-port <n>)",
            cfg.logging_addr
        ),
    }
    outln!(
        "  control API:      http://{}/v1/  (health: /health/live)",
        addrs.control
    );
    outln!(
        "  profile: {} ({})",
        cfg.profile.as_str(),
        match cfg.profile {
            config::CompatibilityProfile::Emulator =>
                "reproduces the official emulators, including their documented limitations",
            config::CompatibilityProfile::Strict =>
                "behaves like production Firebase where the official emulators do not",
        }
    );
    if verbosity == Verbosity::Debug {
        outln!("  productionExact: {}", cfg.production_exact);
        for setting in &cfg.development_defaults {
            outln!(
                "    {}: {} ({})",
                setting["key"].as_str().unwrap_or_default(),
                setting["value"].as_str().unwrap_or_default(),
                setting["source"].as_str().unwrap_or_default()
            );
        }
    } else {
        outln!(
            "  productionExact: {} ({} development defaults; use --plan to list)",
            cfg.production_exact,
            cfg.development_defaults.len()
        );
    }
    if let Some(output) = write_missing_indexes {
        outln!(
            "  missing indexes:  recording to {} on exit (--write-missing-indexes)",
            output.path.display()
        );
    }
    outln!(
        "  edition: {}   clock: {}{}",
        cfg.edition,
        cfg.clock_start,
        if cfg.clock_start_pinned {
            " (pinned by daemon.clockStart)"
        } else {
            " (wall clock at start; pin with daemon.clockStart)"
        }
    );
    outln!("{}", daemon::clock_mode_line(cfg));
}

/// Everything an export reads, held for as long as the daemon runs.
///
/// The Emulator Hub route, `fireemu emulators:export` (through that route) and
/// `--export-on-exit` all go through this one object, so there is a single description of
/// what an export covers and a single place that decides the directory may be written.
struct Exporter {
    backend: Arc<LocalBackend>,
    auth: Arc<fireemu_core_auth::store::AuthRegistry>,
    storage: Arc<fireemu_adapter_http::storage::StorageState>,
    clock: Arc<Mutex<VirtualClock>>,
    project: String,
    products: import_export::Products,
    blocking: Option<Arc<dyn fireemu_adapter_http::identity_toolkit::AuthBlockingHook>>,
    auth_operation_gate: Arc<Mutex<()>>,
    /// The Realtime Database namespaces.
    database: Arc<Mutex<fireemu_adapter_database::rest::Database>>,
    /// Present when the Pub/Sub emulator is running in this suite so export reports can describe
    /// omitted broker state.
    pubsub: Option<fireemu_adapter_pubsub::PubSubHandle>,
    /// Local Remote Config stores so export reports can warn when published templates are omitted.
    remote_config: Arc<fireemu_adapter_http::remote_config::RemoteConfigStores>,
    /// Other running services whose state is not included in portable CLI exports.
    omitted_running_services: Vec<String>,
}

impl Exporter {
    fn endpoints(&self) -> import_export::Endpoints<'_> {
        import_export::Endpoints {
            backend: &self.backend,
            auth: &self.auth,
            storage: &self.storage,
            clock: &self.clock,
            database: &self.database,
            project: &self.project,
            blocking: self.blocking.as_deref(),
            auth_operation_gate: Some(&self.auth_operation_gate),
        }
    }

    fn storage_omission_report(
        &self,
        storage_omissions: fireemu_core_storage::store::StorageExportOmissions,
        warnings: &mut Vec<String>,
    ) -> Option<hub::StorageExportOmissionsReport> {
        if !self.products.storage || storage_omissions.is_empty() {
            return None;
        }
        let mut parts = Vec::new();
        if storage_omissions.noncurrent_generations > 0 {
            parts.push(format!(
                "{} noncurrent generation(s)",
                storage_omissions.noncurrent_generations
            ));
        }
        if storage_omissions.versioned_buckets > 0 {
            parts.push(format!(
                "{} bucket(s) with versioning configuration",
                storage_omissions.versioned_buckets
            ));
        }
        if storage_omissions.labeled_buckets > 0 {
            parts.push(format!(
                "{} bucket(s) with custom bucket metadata/labels",
                storage_omissions.labeled_buckets
            ));
        }
        if storage_omissions.public_read_objects > 0 {
            parts.push(format!(
                "{} publicRead object(s)",
                storage_omissions.public_read_objects
            ));
        }
        warnings.push(format!(
            "storage export preserves live objects and uniformBucketLevelAccess only; omitted {} (use Test World checkpoints to preserve historical generations, bucket settings, and publicRead ACLs)",
            parts.join(", ")
        ));
        Some(hub::StorageExportOmissionsReport {
            noncurrent_generations: storage_omissions.noncurrent_generations,
            versioned_buckets: storage_omissions.versioned_buckets,
            labeled_buckets: storage_omissions.labeled_buckets,
            public_read_objects: storage_omissions.public_read_objects,
        })
    }

    fn build_report(
        &self,
        storage_omissions: fireemu_core_storage::store::StorageExportOmissions,
    ) -> hub::ExportReport {
        let mut exported_services = Vec::new();
        if self.products.firestore {
            exported_services.push("firestore".to_owned());
        }
        if self.products.auth {
            exported_services.push("auth".to_owned());
        }
        if self.products.storage {
            exported_services.push("storage".to_owned());
        }
        if self.products.database {
            exported_services.push("database".to_owned());
        }

        let mut warnings = Vec::new();
        let storage_omitted = self.storage_omission_report(storage_omissions, &mut warnings);

        let mut omitted_services = Vec::new();
        if let Some(pubsub) = &self.pubsub {
            let (topics, subscriptions) = pubsub.resource_counts(&self.project);
            let details = format!("{topics} topic(s), {subscriptions} subscription(s)");
            let reason = "CLI export does not include Pub/Sub broker state; use Test World checkpoints to save and restore topics and subscriptions".to_owned();
            warnings.push(format!(
                "pubsub is running ({details}) and is not included in CLI exports; use Test World checkpoints to preserve local broker state"
            ));
            omitted_services.push(hub::OmittedExportService {
                service: "pubsub".to_owned(),
                reason,
                details: Some(details),
            });
        }
        let (rc_client, rc_server) = self.remote_config.published_version_counts();
        if rc_client > 0 || rc_server > 0 {
            let details = format!(
                "{rc_client} client template version(s), {rc_server} server template version(s)"
            );
            let reason = "CLI export does not include Remote Config templates; use Test World checkpoints to save and restore template history".to_owned();
            warnings.push(format!(
                "remote_config has published templates ({details}) that are not included in CLI exports; use Test World checkpoints to preserve them"
            ));
            omitted_services.push(hub::OmittedExportService {
                service: "remote_config".to_owned(),
                reason,
                details: Some(details),
            });
        }
        for service in &self.omitted_running_services {
            let reason = match service.as_str() {
                "tasks" | "eventarc" => format!(
                    "CLI export does not include {service} state (scheduled tasks and in-flight events are not preserved by CLI exports or Test World checkpoints)"
                ),
                "appcheck" => "CLI export does not include App Check state (debug token registrations and metrics are not preserved by CLI exports)".to_owned(),
                _ => format!("CLI export does not include {service} state"),
            };
            warnings.push(format!("{service} is running: {reason}"));
            omitted_services.push(hub::OmittedExportService {
                service: service.clone(),
                reason,
                details: None,
            });
        }

        hub::ExportReport {
            warnings,
            exported_services,
            omitted_services,
            storage_omitted,
        }
    }
}

impl hub::ExportRunner for Exporter {
    fn export(&self, path: &Path, initiated_by: &str) -> Result<hub::ExportReport, String> {
        // The overwrite policy runs inside the export, on the resolved target, after its owner
        // and mode were checked.
        let storage_omissions =
            import_export::export(path, self.products, &self.endpoints(), initiated_by)
                .map_err(|e| e.to_string())?;
        Ok(self.build_report(storage_omissions))
    }
}

/// The stop signals, installed before the daemon advertises readiness.
///
/// Installing a handler is what replaces a signal's default disposition, and the default
/// disposition for SIGTERM terminates the process without running a single destructor.
/// Registering lazily inside the serving `select!` left a window that opened the moment the
/// readiness banner was printed: a SIGTERM arriving there killed the daemon outright, so the
/// Hub locator outlived the process that wrote it. The handlers therefore go up before the
/// suite is assembled; a signal that arrives before the watcher first polls them is buffered
/// and delivered on that poll.
///
/// SIGHUP (a closed terminal, a dropped SSH session) and SIGQUIT stop the daemon as SIGTERM
/// does, with the export on exit and the cleanup, as the official emulator handles all four
/// (firebase-tools `shutdownWhenKilled`). Their default disposition killed the daemon outright.
pub(crate) struct ShutdownSignals {
    #[cfg(unix)]
    handlers: [(StopSignal, Option<tokio::signal::unix::Signal>); 4],
}

/// A signal that asks the daemon to stop. Windows raises only `Interrupt` (Ctrl-C).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) enum StopSignal {
    /// SIGINT, which is also what Ctrl-C raises.
    Interrupt,
    /// SIGTERM, so a killed daemon still stops its runner.
    Terminate,
    /// SIGHUP: the controlling terminal or session went away.
    Hangup,
    /// SIGQUIT (Ctrl-\).
    Quit,
}

#[cfg_attr(not(unix), allow(dead_code))]
impl StopSignal {
    pub(crate) const ALL: [Self; 4] = [Self::Interrupt, Self::Terminate, Self::Hangup, Self::Quit];

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Interrupt => "SIGINT",
            Self::Terminate => "SIGTERM",
            Self::Hangup => "SIGHUP",
            Self::Quit => "SIGQUIT",
        }
    }

    /// The POSIX signal number (the same on Linux and macOS), for the `128 + n` exit status.
    pub(crate) fn number(self) -> i32 {
        match self {
            Self::Interrupt => 2,
            Self::Terminate => 15,
            Self::Hangup => 1,
            Self::Quit => 3,
        }
    }

    /// The line printed when the signal starts the shutdown.
    pub(crate) fn announcement(self) -> String {
        match self {
            Self::Interrupt => "shutting down (press Ctrl-C again to stop at once)".to_owned(),
            other => format!("shutting down ({})", other.name()),
        }
    }

    /// What the exec command is sent: an interrupt keeps its identity, every other stop
    /// request asks the command to terminate.
    pub(crate) fn child_signal(self) -> &'static str {
        match self {
            Self::Interrupt => "-INT",
            Self::Terminate | Self::Hangup | Self::Quit => "-TERM",
        }
    }

    #[cfg(unix)]
    fn kind(self) -> tokio::signal::unix::SignalKind {
        use tokio::signal::unix::SignalKind;
        match self {
            Self::Interrupt => SignalKind::interrupt(),
            Self::Terminate => SignalKind::terminate(),
            Self::Hangup => SignalKind::hangup(),
            Self::Quit => SignalKind::quit(),
        }
    }
}

/// How long after a counted stop signal another one is taken for the same request delivered
/// twice: Ctrl-C reaches the daemon from the terminal (the whole foreground group) and again
/// from the npm launcher, which forwards its own copy. The official emulator ignores a repeat
/// within 100 ms; the launcher's forward can take longer on a loaded machine.
pub(crate) const STOP_REPEAT_WINDOW: std::time::Duration = std::time::Duration::from_millis(500);

/// What a stop signal means given the ones before it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StopStep {
    /// The first request: begin the graceful shutdown.
    Begin,
    /// A repeat inside [`STOP_REPEAT_WINDOW`] of the first: the same request, ignored.
    Duplicate,
    /// A second request: stop at once.
    Force,
}

/// Counts stop signals: the first begins the shutdown, a later one outside the repeat window
/// forces the exit, and one inside it is a duplicate delivery.
#[derive(Debug, Default)]
pub(crate) struct StopCounter {
    first: Option<std::time::Instant>,
}

impl StopCounter {
    pub(crate) fn observe(&mut self, now: std::time::Instant) -> StopStep {
        match self.first {
            None => {
                self.first = Some(now);
                StopStep::Begin
            }
            Some(first) if now.saturating_duration_since(first) < STOP_REPEAT_WINDOW => {
                StopStep::Duplicate
            }
            Some(_) => StopStep::Force,
        }
    }
}

/// The first stop request, as the serving loop sees it.
pub(crate) struct StopRequests {
    requests: tokio::sync::mpsc::UnboundedReceiver<StopSignal>,
    /// The exec or seed command running now, killed by a forced exit. A forced exit holds the
    /// lock from reading it to the process exit, so a command cleared here is never signalled.
    command: Arc<Mutex<Option<u32>>>,
}

impl StopRequests {
    /// Resolves on the first stop request; never resolves once the watcher is gone.
    pub(crate) async fn recv(&mut self) -> StopSignal {
        match self.requests.recv().await {
            Some(signal) => signal,
            None => std::future::pending().await,
        }
    }

    /// The stop request that already arrived, if any, without waiting.
    pub(crate) fn pending(&mut self) -> Option<StopSignal> {
        self.requests.try_recv().ok()
    }

    /// Records the command a forced exit must not leave behind (`None` once it was reaped).
    pub(crate) fn set_command(&self, pid: Option<u32>) {
        *self
            .command
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = pid;
    }
}

impl ShutdownSignals {
    /// Installs the handlers. Called from inside the runtime, before anything an operator
    /// or a test can observe as readiness. A handler that cannot be installed never
    /// resolves, which is what a platform without the signal already did.
    pub(crate) fn install() -> Self {
        // Fix the command's signal target while stdin is still what the operator started us on.
        #[cfg(not(windows))]
        let _ = own_process_group();
        Self {
            #[cfg(unix)]
            handlers: StopSignal::ALL
                .map(|signal| (signal, tokio::signal::unix::signal(signal.kind()).ok())),
        }
    }

    /// Resolves on the next stop signal.
    async fn recv(&mut self) -> StopSignal {
        #[cfg(unix)]
        {
            async fn next(
                handler: &mut (StopSignal, Option<tokio::signal::unix::Signal>),
            ) -> StopSignal {
                let (signal, handler) = handler;
                if let Some(handler) = handler {
                    if handler.recv().await.is_some() {
                        return *signal;
                    }
                }
                std::future::pending().await
            }
            let [interrupt, terminate, hangup, quit] = &mut self.handlers;
            tokio::select! {
                signal = next(interrupt) => signal,
                signal = next(terminate) => signal,
                signal = next(hangup) => signal,
                signal = next(quit) => signal,
            }
        }
        #[cfg(not(unix))]
        {
            // Windows has Ctrl-C only. A listener that cannot be set up never resolves, so a
            // failure is not taken for a stream of interrupts.
            match tokio::signal::ctrl_c().await {
                Ok(()) => StopSignal::Interrupt,
                Err(_) => std::future::pending().await,
            }
        }
    }

    /// Hands the signals to a watcher task for the rest of the process's life. The first
    /// request is announced and passed to the serving loop; a second one, whenever it comes
    /// (during the export, the command's cleanup or the Functions shutdown), stops the
    /// process at once with a message, killing the running command.
    pub(crate) fn watch(mut self, quiet: bool) -> StopRequests {
        let (sender, requests) = tokio::sync::mpsc::unbounded_channel();
        let command = Arc::new(Mutex::new(None));
        let running = command.clone();
        let acknowledgement = launcher_stop_acknowledgement();
        tokio::spawn(async move {
            let mut counter = StopCounter::default();
            loop {
                let signal = self.recv().await;
                match counter.observe(std::time::Instant::now()) {
                    StopStep::Begin => {
                        // The request goes out first: the start looks for it before it
                        // spawns a command, and no output failure may keep the shutdown from
                        // starting.
                        let _ = sender.send(signal);
                        if let Some(path) = &acknowledgement {
                            // Best effort: without it the launcher forwards its copy, which
                            // the repeat window absorbs unless the launcher is late. Created
                            // exclusively: an existing file, link or pipe at the path is
                            // neither followed, truncated nor waited for.
                            let _ = std::fs::OpenOptions::new()
                                .write(true)
                                .create_new(true)
                                .open(path)
                                .and_then(|mut file| {
                                    std::io::Write::write_all(&mut file, signal.name().as_bytes())
                                });
                        }
                        if !quiet {
                            let _ = diagnostic_aside(
                                crate::term::Stream::Stdout,
                                signal.announcement(),
                            );
                        }
                    }
                    StopStep::Duplicate => {}
                    StopStep::Force => force_exit(signal, &running),
                }
            }
        });
        StopRequests { requests, command }
    }
}

/// The environment variables through which the npm launcher asks for a stop acknowledgement:
/// its own process id and the file to create once the shutdown has begun.
#[cfg(unix)]
pub(crate) const LAUNCHER_PID_ENV: &str = "FIREEMU_LAUNCHER_PID";
#[cfg(unix)]
pub(crate) const STOP_ACKNOWLEDGEMENT_ENV: &str = "FIREEMU_STOP_ACK_FILE";

/// Where to acknowledge the first stop request for the npm launcher, when this process is the
/// launcher's own child.
///
/// One Ctrl-C reaches the daemon from the terminal (the foreground group) and again from the
/// launcher, which forwards its copy. A launcher that was late (suspended, or its event loop
/// starved) would forward after [`STOP_REPEAT_WINDOW`], and the forward would count as a second
/// request. The launcher therefore reads this file, synchronously, before it forwards its first
/// signal, and keeps the copy to itself when the daemon is already shutting down.
///
/// The variables are inherited by every process below the launcher, so the file is honoured
/// only when the parent process is the launcher that named it: a daemon started by the exec
/// command of another daemon must not acknowledge on the outer one's behalf.
fn launcher_stop_acknowledgement() -> Option<PathBuf> {
    #[cfg(unix)]
    {
        stop_acknowledgement_for(
            std::env::var(LAUNCHER_PID_ENV).ok().as_deref(),
            std::env::var_os(STOP_ACKNOWLEDGEMENT_ENV),
            rustix::process::getppid()
                .map(rustix::process::Pid::as_raw_nonzero)
                .map(std::num::NonZero::get),
        )
    }
    #[cfg(not(unix))]
    {
        // The Windows launcher forwards nothing: the console delivers Ctrl-C to the daemon.
        None
    }
}

/// The acknowledgement file named by `file`, when `launcher` is the decimal id of `parent`.
#[cfg_attr(not(unix), allow(dead_code))]
fn stop_acknowledgement_for(
    launcher: Option<&str>,
    file: Option<std::ffi::OsString>,
    parent: Option<i32>,
) -> Option<PathBuf> {
    let launcher = launcher?.parse::<i32>().ok()?;
    let file = file.filter(|file| !file.is_empty())?;
    (Some(launcher) == parent).then(|| PathBuf::from(file))
}

/// Writes a stop-signal line, ignoring every write error: the signal handling must not depend
/// on whether anybody can read it (a full disk, a closed pipe, a hung-up terminal).
fn diagnostic(mut stream: impl std::io::Write, line: &str) {
    let _ = writeln!(stream, "{line}");
}

/// Writes a stop-signal line on a thread of its own, so a stream nobody drains (a full pipe)
/// blocks that thread and never the watcher. The receiver reports when the line was written.
fn diagnostic_aside(stream: crate::term::Stream, line: String) -> std::sync::mpsc::Receiver<()> {
    let (written, receiver) = std::sync::mpsc::channel();
    let _ = std::thread::Builder::new()
        .name("fireemu-stop-line".to_owned())
        .spawn(move || {
            let line = crate::term::paint(stream, &line);
            match stream {
                crate::term::Stream::Stdout => diagnostic(std::io::stdout(), &line),
                crate::term::Stream::Stderr => diagnostic(std::io::stderr(), &line),
            }
            let _ = written.send(());
        });
    receiver
}

/// How long a forced exit waits for its message to be written before it exits anyway.
const FORCED_EXIT_MESSAGE_WAIT: std::time::Duration = std::time::Duration::from_millis(200);

/// Stops the process on a second stop request, without the export or the rest of the cleanup.
fn force_exit(signal: StopSignal, command: &Mutex<Option<u32>>) -> ! {
    // Held until the exit, so the serving loop cannot register or clear a command between the
    // read and the kill. (It does not stop `child.wait()` from reaping: the slot is cleared right
    // after the reap, a window of a few instructions in the serving task.)
    let command = command
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    #[cfg(not(windows))]
    if let Some(pid) = *command {
        signal_child(pid, "-KILL");
    }
    // Windows ends the command's Job Object with the process.
    #[cfg(windows)]
    let _ = &command;
    let written = diagnostic_aside(
        crate::term::Stream::Stderr,
        format!(
            "error: {} received again: stopping now, without the export on exit or the rest of the shutdown",
            signal.name()
        ),
    );
    let _ = written.recv_timeout(FORCED_EXIT_MESSAGE_WAIT);
    std::process::exit(128 + signal.number())
}

/// A 128-bit secret from the operating system's entropy source; the daemon refuses to start
/// without one (these values authorize control and runner access).
fn random_secret() -> Result<String, String> {
    fireemu_adapter_support::entropy::hex_128()
        .map_err(|e| format!("cannot draw the control token: {e}"))
}

/// Installs the operating system CSPRNG as the Auth stores' credential entropy, so a daemon
/// run with a fixed seed still issues unpredictable action codes, verification sessions,
/// refresh tokens and TOTP secrets. The daemon refuses to start without one.
fn install_auth_credential_entropy() -> Result<(), String> {
    fireemu_adapter_support::entropy::fill(&mut [0_u8; 8])
        .map_err(|e| format!("cannot draw Auth credentials: {e}"))?;
    fireemu_core_auth::store::install_credential_entropy(|dest| {
        fireemu_adapter_support::entropy::fill(dest).is_ok()
    });
    Ok(())
}

#[cfg(test)]
mod credential_entropy_tests {
    use fireemu_core_auth::mfa::TotpPolicy;
    use fireemu_core_auth::store::{AuthStore, OobRequestType};
    use fireemu_core_types::determinism::SplitMix64;
    use fireemu_core_types::time::LogicalInstant;

    /// Two daemons with the same seed issue different action codes once the OS CSPRNG is
    /// installed, and the codes keep their shape.
    #[test]
    fn a_seeded_daemon_issues_unpredictable_action_codes() {
        super::install_auth_credential_entropy().unwrap();
        let code = || {
            AuthStore::new(
                "demo-app",
                SplitMix64::new(0x2A ^ 0xA0),
                TotpPolicy::default(),
            )
            .create_oob_code(
                OobRequestType::PasswordReset,
                "a@example.com",
                None,
                None,
                LogicalInstant::from_unix_seconds(1_788_004_860),
            )
            .unwrap()
        };
        let (first, second) = (code(), code());
        assert_ne!(first, second);
        for code in [first, second] {
            assert_eq!(code.len(), "oob-".len() + 16 + 4, "{code}");
            assert!(code.ends_with("0001"), "{code}");
        }
    }
}

/// An unpredictable 128-bit daemon-local incarnation from the operating system CSPRNG.
fn random_u128() -> Result<u128, String> {
    fireemu_adapter_support::entropy::u128_value()
        .map_err(|e| format!("cannot build a daemon incarnation: {e}"))
}

/// An unpredictable 128-bit project session epoch from the operating system CSPRNG (spec 7.2).
fn random_epoch() -> Result<fireemu_core_app_check::ProjectEpoch, String> {
    random_u128().map(fireemu_core_app_check::ProjectEpoch::new)
}

/// Builds the App Check state from canonical configuration: the registry, a fresh epoch per
/// registered project, and the shell implementations of the core's cryptographic traits.
fn app_check_state(
    cfg: &RuntimeConfig,
    clock: &Arc<Mutex<VirtualClock>>,
    barrier: &Arc<fireemu_core_session::barrier::AdmissionBarrier>,
    control_token: &str,
    signer: Arc<fireemu_adapter_http::signing::AppCheckRsaSigner>,
    quiet: bool,
) -> Result<Arc<fireemu_adapter_http::app_check::AppCheckState>, String> {
    let mut registry =
        fireemu_core_app_check::AppCheckRegistry::new(cfg.app_check.token_ttl_seconds)
            .map_err(|e| format!("appCheck.tokenTtlSeconds: {e}"))?;
    if !quiet {
        let notified = Arc::new(Mutex::new(std::collections::BTreeSet::<&'static str>::new()));
        registry.set_denial_notice(Arc::new(move |obs| {
            let first = notified.lock().is_ok_and(|mut set| set.insert(obs.service));
            if first {
                if obs.mode == fireemu_core_app_check::BaselineMode::Enforced {
                    errln!(
                        "note: {}: App Check rejected {} ({}; appCheck.services.{} = \"enforced\")",
                        obs.service,
                        obs.operation,
                        obs.category,
                        obs.service
                    );
                } else {
                    errln!(
                        "note: {}: App Check rejected {} ({})",
                        obs.service,
                        obs.operation,
                        obs.category
                    );
                }
            }
        }));
    }
    for registration in cfg.app_check.registrations().map_err(|e| e.to_string())? {
        registry
            .register_app(registration)
            .map_err(|e| format!("appCheck.apps: {e}"))?;
    }
    let projects: std::collections::BTreeSet<String> = cfg
        .app_check
        .apps
        .iter()
        .map(|a| a.project_id.clone())
        .collect();
    for project in &projects {
        registry.set_project_epoch(project, random_epoch()?);
    }
    Ok(Arc::new(fireemu_adapter_http::app_check::AppCheckState {
        registry: Arc::new(RwLock::new(registry)),
        signer,
        clock: clock.clone(),
        control_token: control_token.to_owned(),
        hasher: Arc::new(fireemu_adapter_http::signing::Sha256DebugTokenHasher),
        constant_time: Arc::new(fireemu_adapter_http::signing::SubtleConstantTimeEq),
        secrets: Arc::new(fireemu_adapter_http::signing::OsDebugSecrets),
        barrier: Some(barrier.clone()),
        open_debug_tokens: (cfg.app_check.debug_tokens == config::AppCheckDebugTokens::Any)
            .then(|| cfg.auth_project.clone()),
    }))
}

/// One product's App Check baseline policy, or `None` when its effective mode is `off`.
///
/// `off` is represented by the absence of a policy, so an adapter that holds `None` never
/// collects a header and never classifies anything (specification section 12.1).
fn service_admission(
    gate: Option<&fireemu_core_app_check::AppCheckGate>,
    service: &'static str,
    mode: fireemu_core_app_check::verify::BaselineMode,
) -> Option<Arc<fireemu_core_app_check::ServiceAdmission>> {
    fireemu_core_app_check::ServiceAdmission::new(gate?.clone(), service, mode).map(Arc::new)
}

/// The Firestore Security Rules state of the default database, and the rules file of each named
/// database that has one.
fn print_rules_status(cfg: &RuntimeConfig, loaded: bool) {
    const HOW_TO_LOAD: &str =
        "set firestore.rules in firebase.json, rules.source in fireemu.toml, or PUT /v1/rules";
    match (cfg.rules_enforced, loaded) {
        (false, _) => {
            outln!("  firestore rules:  disabled by config (every request is allowed)");
        }
        (true, false) if cfg.refuse_without_ruleset => outln!(
            "  firestore rules:  none loaded, so every client request is refused with PERMISSION_DENIED, as production refuses it without a release; {HOW_TO_LOAD} (the owner credential and the Admin SDK are unaffected)"
        ),
        (true, false) => outln!(
            "  firestore rules:  none loaded, so every request is allowed, as the official emulator allows it; {HOW_TO_LOAD} to enforce rules"
        ),
        (true, true) => outln!(
            "  firestore rules:  enforced from {}",
            cfg.rules_file.as_deref().unwrap_or("config")
        ),
    }
    if cfg.rules_enforced {
        for (database, files) in &cfg.firestore_databases {
            if database == fireemu_core_types::ids::DatabaseId::DEFAULT {
                continue;
            }
            if let Some(path) = &files.rules {
                outln!("  firestore rules [{database}]: enforced from {path}");
            }
        }
    }
}

fn resolved_output_file(path: &Path) -> PathBuf {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().map_or_else(|_| path.to_path_buf(), |cwd| cwd.join(path))
    };
    if let Ok(canon) = std::fs::canonicalize(&absolute) {
        return canon;
    }
    if let (Some(parent), Some(name)) = (absolute.parent(), absolute.file_name()) {
        if let Ok(canon_parent) = std::fs::canonicalize(parent) {
            return canon_parent.join(name);
        }
    }
    let mut normalized = PathBuf::new();
    for component in absolute.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

const MAX_BROKER_IDLE_SUBSCRIPTIONS: usize = 32;

struct PubSubBrokerIdle(fireemu_adapter_pubsub::PubSubHandle);

impl fireemu_adapter_http::control::BrokerIdleHook for PubSubBrokerIdle {
    fn is_idle(
        &self,
        scope: &fireemu_core_session::tenancy::Scope,
        include_deferred: bool,
    ) -> bool {
        self.0
            .push_is_idle_where(|project| scope.owns_project(project), include_deferred)
    }

    fn state_version(&self) -> u64 {
        self.0.push_state_version()
    }

    fn idle_notify(&self) -> Arc<tokio::sync::Notify> {
        self.0.push_idle_notify()
    }

    fn idle_diagnostics(&self, scope: &fireemu_core_session::tenancy::Scope) -> serde_json::Value {
        let snap = self.0.push_settle_snapshot_where(
            |project| scope.owns_project(project),
            MAX_BROKER_IDLE_SUBSCRIPTIONS,
        );
        let subscriptions: Vec<serde_json::Value> = snap
            .subscriptions
            .into_iter()
            .map(|entry| {
                serde_json::json!({
                    "subscription": entry.subscription,
                    "state": entry.state,
                    "consecutiveFailures": entry.consecutive_failures,
                    "nextRetryAt": entry.next_retry_at.and_then(|t| t.to_rfc3339().ok()),
                })
            })
            .collect();
        serde_json::json!({
            "inFlight": snap.in_flight,
            "ready": snap.ready,
            "deferred": snap.deferred,
            "nextEligibleRetryAt": snap.next_eligible_retry_at.and_then(|t| t.to_rfc3339().ok()),
            "subscriptions": subscriptions,
            "truncated": snap.truncated,
        })
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn control_state(
    cfg: &RuntimeConfig,
    clock: &Arc<Mutex<VirtualClock>>,
    rules: &Arc<RulesetSlot>,
    database_rules: &std::collections::BTreeMap<String, Arc<RulesetSlot>>,
    storage_rules: &Arc<fireemu_adapter_http::storage::StorageRulesRegistry>,
    backend: &Arc<LocalBackend>,
    auth_store: &Arc<Mutex<AuthStore>>,
    storage: &Arc<fireemu_adapter_http::storage::StorageState>,
    functions: Option<&Arc<fireemu_adapter_functions::runtime::FunctionsRuntime>>,
    control_token: String,
    faults: fireemu_core_session::fault::SharedFaultRegistry,
    text_indexes: Arc<Mutex<fireemu_core_firestore::text_index::TextIndexCatalog>>,
    registry: &Arc<fireemu_core_auth::store::AuthRegistry>,
    tenancy: fireemu_core_session::tenancy::SharedTenancy,
    app_check: Option<fireemu_core_app_check::AppCheckGate>,
    pubsub: &Arc<Mutex<fireemu_core_pubsub::PubSubState>>,
    pubsub_handle: &fireemu_adapter_pubsub::PubSubHandle,
    pubsub_resources: &[functions::FunctionPubSubResource],
    realtime_database: &Arc<Mutex<fireemu_adapter_database::rest::Database>>,
    listen_expiry: Option<fireemu_adapter_grpc::rules::ListenExpiry>,
    missing_indexes_reported: bool,
) -> fireemu_adapter_http::control::ControlState {
    let _ = auth_store;
    // Snapshot parts: what the session owns (Firestore databases and their field
    // configuration, buckets, Realtime Database namespaces, users, fault plan, text indexes) and, for the default session, the shared parts (clock, both
    // rulesets; a restore also resets the functions runtime).
    let mut snapshot_hooks: Vec<Arc<dyn fireemu_adapter_http::control::SnapshotHook>> = vec![
        Arc::new(snapshots::Firestore(backend.clone())),
        Arc::new(snapshots::FieldConfig(backend.clone())),
        Arc::new(snapshots::Storage(storage.clone())),
        Arc::new(snapshots::RealtimeDatabase(realtime_database.clone())),
        Arc::new(snapshots::Auth(registry.clone())),
        Arc::new(snapshots::Faults(faults.clone(), cfg.auth_project.clone())),
        Arc::new(snapshots::TextIndexes(
            text_indexes.clone(),
            backend.clone(),
        )),
        Arc::new(snapshots::SessionClock(clock.clone())),
        Arc::new(snapshots::PubSub(pubsub.clone(), pubsub_handle.clone())),
        Arc::new(snapshots::Rules("firestore rules", rules.clone())),
    ];
    for slot in database_rules.values() {
        snapshot_hooks.push(Arc::new(snapshots::Rules(
            "named database rules",
            slot.clone(),
        )));
    }
    snapshot_hooks.push(Arc::new(snapshots::StorageRules(storage_rules.clone())));
    if let Some(runtime) = functions {
        snapshot_hooks.push(Arc::new(snapshots::Functions::new(
            runtime.clone(),
            pubsub_handle.publication_gate(),
        )));
    }
    if let Some(gate) = &app_check {
        snapshot_hooks.push(Arc::new(snapshots::AppCheck(gate.clone())));
    }
    // The default session's scope is wiped by the project hooks; the shared functions
    // runtime is reset afterwards.
    let mut reset_hooks: Vec<Arc<dyn Fn() -> Result<(), String> + Send + Sync>> = Vec::new();
    let pubsub_for_reset = pubsub.clone();
    let pubsub_handle_for_reset = pubsub_handle.clone();
    let functions_for_reset = functions.cloned();
    let pubsub_resources = pubsub_resources.to_vec();
    let pubsub_project = cfg.auth_project.clone();
    reset_hooks.push(Arc::new(move || {
        let _publication = pubsub_handle_for_reset.lock_publication()?;
        if let Some(runtime) = &functions_for_reset {
            runtime.reset();
        }
        reset_function_pubsub_resources(&pubsub_for_reset, &pubsub_project, &pubsub_resources)
    }));
    // Resource diagnostics, one hook per service (spec 15); collected one after another.
    let mut resource_hooks: Vec<Arc<dyn fireemu_adapter_http::control::ResourceHook>> = vec![
        Arc::new(resources::Firestore(backend.clone())),
        Arc::new(resources::Storage(storage.clone())),
        Arc::new(resources::Auth(registry.clone())),
        Arc::new(resources::PubSub(pubsub.clone())),
        Arc::new(resources::RealtimeDatabase(realtime_database.clone())),
        Arc::new(resources::Process),
    ];
    if let Some(runtime) = functions {
        resource_hooks.push(Arc::new(resources::Functions(runtime.clone())));
    }
    let firestore_running = listen_expiry.is_some();
    let runtime_database_rules =
        Arc::new(std::sync::RwLock::new(std::collections::BTreeMap::new()));
    fireemu_adapter_http::control::ControlState {
        clock: clock.clone(),
        require_demo_prefix: cfg.require_demo_prefix,
        edition: cfg.edition,
        capabilities: fireemu_adapter_http::control::CapabilityManifest::lazy({
            let profile = cfg.profile;
            let production_exact = cfg.production_exact;
            let development_defaults = cfg.development_defaults.clone();
            move || control::capabilities_manifest(profile, production_exact, &development_defaults)
        }),
        rules: rules.clone(),
        database_rules: database_rules.clone(),
        runtime_database_rules: runtime_database_rules.clone(),
        storage_rules: storage_rules.clone(),
        reset_hooks,
        snapshot_hooks,
        snapshots: Mutex::new(std::collections::BTreeMap::new()),
        faults: Some(faults),
        text_indexes,
        default_project: cfg.auth_project.clone(),
        tenancy,
        sessions: Mutex::new(std::collections::BTreeMap::from([(
            "default".to_owned(),
            cfg.auth_project.clone(),
        )])),
        resource_hooks,
        project_hooks: Some(Arc::new(sessions::Projects {
            backend: backend.clone(),
            storage: storage.clone(),
            registry: registry.clone(),
            seed: cfg.seed,
            tenant_seeding: cfg
                .tenant_seeding()
                .expect("the tenants were validated when the configuration was read"),
            app_check: app_check.clone(),
            pubsub: pubsub.clone(),
            pubsub_handle: pubsub_handle.clone(),
            realtime_database: realtime_database.clone(),
        })),
        functions: functions.map(|r| {
            Arc::new(functions::Hook(r.clone()))
                as Arc<dyn fireemu_adapter_http::control::FunctionsHook>
        }),
        broker: Some(Arc::new(PubSubBrokerIdle(pubsub_handle.clone()))
            as Arc<dyn fireemu_adapter_http::control::BrokerIdleHook>),
        control_token,
        barrier: Some(backend.barrier()),
        app_check,
        // Exposed listeners can sit behind a forwarder that connects from loopback, so the peer
        // address alone does not prove a local caller: every control request needs the token.
        require_control_token: cfg.allow_non_loopback_hosts,
        remote_config: fireemu_adapter_http::remote_config::RemoteConfigSettings {
            // The strict profile refuses the server conditions production refused; the emulator
            // profile keeps accepting them (RC-OBSERVE-V2-3, ruling 4).
            strict_server_conditions: cfg.profile == config::CompatibilityProfile::Strict,
            // The race loser's recorded 400 (2026-11-21); the emulator profile keeps the 412.
            strict_concurrent_publish: cfg.profile == config::CompatibilityProfile::Strict,
            // The client condition refusals recorded on 2026-11-21; the emulator profile keeps
            // accepting every expression.
            strict_client_conditions: cfg.profile == config::CompatibilityProfile::Strict,
            time_zone_known: Some(|zone: &str| {
                fireemu_adapter_functions::zone::calendar_zone(zone).is_ok()
            }),
            update_user: cfg.remote_config_update_user.clone(),
            // Production's ETags carry the project number (RC-OBSERVE-V2-3); the configured
            // `daemon.authProjectNumbers` entry, else the number Fireemu derives for the project.
            project_number: Some(
                cfg.auth_project_numbers
                    .get(&cfg.auth_project)
                    .copied()
                    .unwrap_or_else(|| {
                        fireemu_adapter_functions::eventarc_channels::project_number(
                            &cfg.auth_project,
                        )
                    }),
            ),
        },
        // Calendar moves of the clock read zones as schedules do, from the bundled database.
        calendar_zones: Some(fireemu_adapter_http::control::CalendarZones {
            default_time_zone: cfg.scheduler_default_time_zone.clone(),
            resolve: Arc::new(|name: &str| {
                fireemu_adapter_functions::zone::calendar_zone(name)
                    .map(|zone| zone as fireemu_adapter_http::control::SharedCalendarZone)
            }),
        }),
        firestore_listen_expiry: listen_expiry.map(|expiry| {
            Arc::new(move || expiry.expire()) as Arc<dyn Fn() -> usize + Send + Sync>
        }),
        firestore_missing_indexes: Some(Arc::new(control::MissingIndexReports {
            enabled: missing_indexes_reported,
        })),
        rules_replay: firestore_running.then(|| {
            Arc::new(control::RulesReplay {
                backend: backend.clone(),
                registry: registry.clone(),
                clock: clock.clone(),
                rules: rules.clone(),
                database_rules: database_rules.clone(),
                runtime_database_rules,
                fallback_default_database_rules: cfg.profile
                    != config::CompatibilityProfile::Strict,
            }) as Arc<dyn fireemu_adapter_http::control::RulesReplayHook>
        }),
    }
}

fn logical_system_time(system_time: std::time::SystemTime) -> LogicalInstant {
    let nanos = system_time
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| {
            i128::try_from(duration.as_nanos()).unwrap_or(i128::MAX)
        });
    LogicalInstant::from_nanos(nanos)
}

#[cfg(test)]
mod storage_strictness_loader_tests {
    use super::*;

    /// A public key generated for these tests; it signs nothing and is no credential.
    const PUBLIC_KEY: &str = "-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtrsZ4pTJlFRUNpx4dEbd
h0zn2JAkmdb3xjKyaQ2WtJGgL45vuyR+E/n8VycyY2D9pQ2aAtsNQfg/Iq09MFc6
vC6r31mdKBv3UW+VfCR6+WhlQFfJ+097oBDdIdpSCOcFecvTSL42DyMyb+es0pq/
0XdN2i4aKkukUNnNQqZZ0JoahyTtD8hGdQ44ynsr/bWsKKdrSLDyTmuBzpcF/Wje
2hhcJL/I3x97SatMCbmtQPxujZt+Hei7jKoKP0Nmyj11z3qRLQPfJGZS0bRmCFnP
it9cUtSPy7hGjUxDnX1xqPCeAcQiAFNv/W9gBwjmUvJlSlh2bNrpQ30eVIyEwn8b
rwIDAQAB
-----END PUBLIC KEY-----
";

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "fireemu-storage-keys-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn signing_keys_are_read_from_the_named_files() {
        let dir = scratch("read");
        let (first, second) = (dir.join("a.pem"), dir.join("b.pem"));
        std::fs::write(&first, PUBLIC_KEY).unwrap();
        std::fs::write(&second, PUBLIC_KEY).unwrap();
        let none = load_signer_keys(&[]).unwrap();
        assert!(none.is_empty());
        let both = load_signer_keys(&[
            first.to_string_lossy().into_owned(),
            second.to_string_lossy().into_owned(),
        ])
        .unwrap();
        assert_eq!(both.len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unreadable_or_unusable_key_file_stops_the_start_without_echoing_contents() {
        let dir = scratch("refuse");
        let missing = dir.join("missing.pem");
        let error = load_signer_keys(&[missing.to_string_lossy().into_owned()]).unwrap_err();
        assert!(
            error.starts_with("storage.signedUrlKeys[0] ")
                && error.contains("missing.pem")
                && error.contains("not found"),
            "{error}"
        );
        let junk = dir.join("junk.pem");
        std::fs::write(&junk, "SECRET-LOOKING-CONTENT").unwrap();
        let error =
            load_signer_keys(&[dir.join("ok.pem").to_string_lossy().into_owned()]).unwrap_err();
        assert!(error.contains("[0]"), "{error}");
        std::fs::write(dir.join("ok.pem"), PUBLIC_KEY).unwrap();
        let error = load_signer_keys(&[
            dir.join("ok.pem").to_string_lossy().into_owned(),
            junk.to_string_lossy().into_owned(),
        ])
        .unwrap_err();
        assert!(error.starts_with("storage.signedUrlKeys[1] "), "{error}");
        assert!(!error.contains("SECRET-LOOKING-CONTENT"), "{error}");
        // A file past the size limit is refused, not read whole.
        let huge = dir.join("huge.pem");
        std::fs::write(
            &huge,
            vec![b' '; fireemu_adapter_http::storage_signature::MAX_KEY_FILE_BYTES + 1],
        )
        .unwrap();
        let error = load_signer_keys(&[huge.to_string_lossy().into_owned()]).unwrap_err();
        assert!(error.contains("too large"), "{error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn storage_cors_rules_are_read_per_bucket() {
        use serde_json::json;
        let cors = std::collections::BTreeMap::from([
            (
                "a-bucket".to_owned(),
                json!([{"origin": ["http://localhost:3000"], "method": ["GET"]}]),
            ),
            ("b-bucket".to_owned(), json!([])),
        ]);
        let loaded = load_storage_cors(&cors).unwrap();
        assert_eq!(loaded.len(), 2);
        assert!(loaded["a-bucket"]
            .actual("http://localhost:3000", "GET")
            .is_some());
        assert!(loaded["b-bucket"].is_empty());
        let bad = std::collections::BTreeMap::from([("a-bucket".to_owned(), json!({}))]);
        let error = load_storage_cors(&bad).unwrap_err();
        assert!(error.starts_with("storage.cors[\"a-bucket\"] "), "{error}");
        assert!(load_storage_cors(&std::collections::BTreeMap::new())
            .unwrap()
            .is_empty());
    }
}

#[cfg(test)]
mod config_reload_tests {
    use super::*;

    #[test]
    fn nfrload_1_repeated_failure_is_quiet_and_backoff_is_capped() {
        let mut tracker = ReloadFailureTracker::default();
        for (attempt, millis) in [750, 1500, 3000, 6000, 8000, 8000].into_iter().enumerate() {
            assert_eq!(tracker.failure("missing".into()), attempt == 0);
            assert_eq!(tracker.delay(), std::time::Duration::from_millis(millis));
        }
        assert!(tracker.failure("permission denied".into()));
        assert_eq!(tracker.delay(), std::time::Duration::from_secs(8));
        assert!(!tracker.failure("permission denied".into()));
        assert!(tracker.failure("missing".into()));
    }

    #[test]
    fn nfrload_2_recovery_resets_warning_and_delay() {
        let mut tracker = ReloadFailureTracker::default();
        let base = std::time::Duration::from_millis(750);
        assert_eq!(tracker.delay(), base);
        assert!(tracker.failure("missing".into()));
        assert!(!tracker.failure("missing".into()));
        assert_eq!(tracker.delay(), base * 2);
        tracker.success();
        assert_eq!(tracker.delay(), base);
        assert!(tracker.failure("missing".into()));
        assert_eq!(tracker.delay(), base);
        assert!(!tracker.failure("missing".into()));
    }

    #[test]
    fn diagnostic_text_only_escapes_controls_and_format_characters() {
        assert_eq!(
            diagnostic_text("\"'\\e\u{301}\n\u{1b}\u{200b}\u{202e}\u{2066}").to_string(),
            "\"'\\e\u{301}\\n\\u{1b}\\u{200b}\\u{202e}\\u{2066}"
        );
    }

    #[test]
    fn toml_errors_without_a_span_have_no_position() {
        let text = format!("{} = 1", vec!["a"; 200].join("."));
        let error = parse_config_text(Path::new("deep.toml"), &text, true).unwrap_err();
        assert_eq!(error.message, "deep.toml: recursion limit");
    }

    proptest::proptest! {
        #[test]
        fn parse_config_text_never_panics_on_arbitrary_utf8(text in proptest::prelude::any::<String>()) {
            let _ = parse_config_text(Path::new("arbitrary.toml"), &text, true);
        }
    }

    /// The file discovery found is parsed from the text read on the handle it was judged by,
    /// never re-read; any other path is read from disk.
    #[test]
    fn a_discovered_file_is_parsed_from_the_judged_text() {
        let dir = scratch("judged-text");
        let found = dir.join("firebase.json");
        let other = dir.join("other.json");
        std::fs::write(&found, r#"{"hosting": {"public": "replaced"}}"#).unwrap();
        std::fs::write(&other, r#"{"hosting": {"public": "other"}}"#).unwrap();
        let raw = RawOptions {
            discovered_text: Some((
                found.clone(),
                Ok(r#"{"hosting": {"public": "judged"}}"#.to_owned()),
            )),
            ..RawOptions::default()
        };
        let (json, canonical) =
            config_document(&raw, &found).unwrap_or_else(|e| panic!("{}", e.message));
        assert!(!canonical);
        assert_eq!(json["hosting"]["public"], "judged");
        let (json, _) = config_document(&raw, &other).unwrap_or_else(|e| panic!("{}", e.message));
        assert_eq!(json["hosting"]["public"], "other");
        // A read failure on the judged handle is reported, not retried from disk.
        let raw = RawOptions {
            discovered_text: Some((
                found.clone(),
                Err("stream did not contain valid UTF-8".to_owned()),
            )),
            ..RawOptions::default()
        };
        let Err(error) = config_document(&raw, &found) else {
            panic!("a failed read on the judged handle must be reported");
        };
        assert!(
            error.message.contains("cannot read") && error.message.contains("UTF-8"),
            "{}",
            error.message
        );
    }
    use fireemu_adapter_grpc::gateway::Gateway;
    use fireemu_core_firestore::index::IndexValidationPolicy;
    use fireemu_core_firestore::index::{IndexSet, PlanningContext};
    use fireemu_core_types::edition::{FirestoreApiMode, FirestoreEdition};

    const RULES_ONE: &str = "rules_version = '2'; service cloud.firestore { match /databases/{database}/documents { match /{document=**} { allow read: if true; } } }";
    const RULES_TWO: &str = "rules_version = '2'; service cloud.firestore { match /databases/{database}/documents { match /{document=**} { allow write: if false; } } }";
    const RULES_DENY_READ: &str = "rules_version = '2'; service cloud.firestore { match /databases/{database}/documents { match /{document=**} { allow read: if false; } } }";
    const STORAGE_ALLOW: &str = "rules_version = '2'; service firebase.storage { match /b/{bucket}/o { match /{path=**} { allow read: if true; } } }";
    const STORAGE_DENY: &str = "rules_version = '2'; service firebase.storage { match /b/{bucket}/o { match /{path=**} { allow read: if false; } } }";
    const STORAGE_WRITE: &str = "rules_version = '2'; service firebase.storage { match /b/{bucket}/o { match /{path=**} { allow write: if true; } } }";
    const INDEXES_ONE: &str = r#"{"indexes":[{"collectionGroup":"items","queryScope":"COLLECTION","fields":[{"fieldPath":"a","order":"ASCENDING"},{"fieldPath":"b","order":"DESCENDING"}]}],"fieldOverrides":[]}"#;
    const INDEXES_TWO: &str = r#"{"indexes":[{"collectionGroup":"other","queryScope":"COLLECTION","fields":[{"fieldPath":"c","order":"ASCENDING"},{"fieldPath":"d","order":"DESCENDING"}]}],"fieldOverrides":[]}"#;

    #[test]
    fn storage_spill_directory_is_opt_in_and_removed_on_drop() {
        use fireemu_core_types::determinism::SplitMix64;

        let mut cfg = RuntimeConfig::default();
        let clock = Arc::new(Mutex::new(VirtualClock::new(cfg.clock_start)));
        let auth = Arc::new(Mutex::new(fireemu_core_auth::store::AuthStore::new(
            &cfg.auth_project,
            SplitMix64::new(cfg.seed),
            cfg.auth_totp.unwrap_or_default(),
        )));
        let registry = Arc::new(fireemu_core_auth::store::AuthRegistry::new(
            &cfg.auth_project,
            auth,
        ));
        let tenancy = Arc::new(RwLock::new(fireemu_core_session::tenancy::Tenancy::new(
            &cfg.auth_project,
        )));
        let rules = Arc::new(fireemu_adapter_http::storage::StorageRulesRegistry::global(
            Arc::new(RulesetSlot::default()),
        ));
        let gateway = Gateway {
            enforce_limits: cfg.enforce_limits,
            ctx: PlanningContext {
                edition: cfg.edition,
                api_mode: cfg.api_mode,
                policy: cfg.index_policy(),
            },
            indexes: IndexSet::default(),
        };
        let backend = Arc::new(LocalBackend::new(gateway, clock.clone(), cfg.seed));
        let faults = Arc::new(fireemu_core_session::fault::FaultRegistry::new());
        let root = scratch("spill-opt-in");
        let path = root.join(format!("fireemu-spill-{}", std::process::id()));
        assert!(!path.exists());
        let build = |cfg: &RuntimeConfig| {
            storage_state(
                cfg,
                &root,
                &clock,
                &registry,
                &tenancy,
                &rules,
                None,
                &backend,
                &faults,
                None,
                None,
                String::new(),
                String::new(),
            )
        };
        let state = build(&cfg).unwrap();
        assert!(!path.exists());
        drop(state);
        cfg.storage_spill_object_bytes = Some(1);
        #[cfg(unix)]
        {
            let state = build(&cfg).unwrap();
            assert!(path.is_dir());
            drop(state);
            assert!(!path.exists());
        }
        #[cfg(not(unix))]
        {
            let Err(error) = build(&cfg) else {
                panic!("enabling process spill must be refused");
            };
            assert_eq!(
                error,
                "cannot create Storage spill directory: process spill is unsupported"
            );
            assert!(!path.exists());
        }
    }

    #[cfg(unix)]
    #[test]
    fn storage_spill_directory_is_released_at_shutdown_while_the_state_lives() {
        use fireemu_core_types::determinism::SplitMix64;

        let mut cfg = RuntimeConfig::default();
        let clock = Arc::new(Mutex::new(VirtualClock::new(cfg.clock_start)));
        let auth = Arc::new(Mutex::new(fireemu_core_auth::store::AuthStore::new(
            &cfg.auth_project,
            SplitMix64::new(cfg.seed),
            cfg.auth_totp.unwrap_or_default(),
        )));
        let registry = Arc::new(fireemu_core_auth::store::AuthRegistry::new(
            &cfg.auth_project,
            auth,
        ));
        let tenancy = Arc::new(RwLock::new(fireemu_core_session::tenancy::Tenancy::new(
            &cfg.auth_project,
        )));
        let rules = Arc::new(fireemu_adapter_http::storage::StorageRulesRegistry::global(
            Arc::new(RulesetSlot::default()),
        ));
        let gateway = Gateway {
            enforce_limits: cfg.enforce_limits,
            ctx: PlanningContext {
                edition: cfg.edition,
                api_mode: cfg.api_mode,
                policy: cfg.index_policy(),
            },
            indexes: IndexSet::default(),
        };
        let backend = Arc::new(LocalBackend::new(gateway, clock.clone(), cfg.seed));
        let faults = Arc::new(fireemu_core_session::fault::FaultRegistry::new());
        let root = scratch("spill-shutdown");
        let path = root.join(format!("fireemu-spill-{}", std::process::id()));
        assert!(!path.exists());
        let build = |cfg: &RuntimeConfig| {
            storage_state(
                cfg,
                &root,
                &clock,
                &registry,
                &tenancy,
                &rules,
                None,
                &backend,
                &faults,
                None,
                None,
                String::new(),
                String::new(),
            )
            .unwrap()
        };
        let state = build(&cfg);
        assert!(!path.exists());
        drop(state);
        cfg.storage_spill_object_bytes = Some(1);
        let state = build(&cfg);
        assert!(path.is_dir());
        release_storage_spill(&state);
        assert!(
            !path.exists(),
            "shutdown must remove the spill directory while the state is still alive"
        );
        drop(state);
    }

    /// Every ruleset slot the daemon creates at start carries the profile's meaning of a lone
    /// surrogate escape (`string-escape#esc-high`), also after a reload.
    #[test]
    fn storage_slots_carry_the_profile_s_lone_surrogate_meaning() {
        use fireemu_core_rules::ast::LoneSurrogates;
        let dir = scratch("storage-lone-surrogate");
        let path = dir.join("storage.rules").display().to_string();
        std::fs::write(&path, STORAGE_DENY).unwrap();
        for (profile, literals) in [
            (
                config::CompatibilityProfile::Emulator,
                LoneSurrogates::Official,
            ),
            (
                config::CompatibilityProfile::Strict,
                LoneSurrogates::Production,
            ),
        ] {
            for per_target in [false, true] {
                let cfg = RuntimeConfig {
                    profile,
                    storage_rules_file: (!per_target).then(|| path.clone()),
                    storage_rules_by_target: if per_target {
                        std::collections::BTreeMap::from([("t".to_owned(), path.clone())])
                    } else {
                        std::collections::BTreeMap::new()
                    },
                    storage_buckets_by_target: std::collections::BTreeMap::from([(
                        "t".to_owned(),
                        vec!["t.test".to_owned()],
                    )]),
                    ..RuntimeConfig::default()
                };
                let loaded =
                    load_storage_rules_registry(&cfg, &mut RulesCompilationCache::default())
                        .unwrap();
                let slot = &loaded.watched[0].1;
                assert_eq!(slot.lone_surrogates(), Some(literals));
                let held = |slot: &RulesetSlot| {
                    slot.snapshot()
                        .unwrap()
                        .ruleset
                        .as_ref()
                        .unwrap()
                        .lone_surrogates()
                };
                assert_eq!(held(slot), literals);
                slot.replace_source(STORAGE_ALLOW).unwrap();
                assert_eq!(held(slot), literals);
            }
        }
    }

    #[test]
    fn storage_startup_keeps_identical_targets_independent_and_reports_the_failing_path() {
        let dir = scratch("identical-storage-startup");
        let first_path = dir.join("first.rules").display().to_string();
        let second_path = dir.join("second.rules").display().to_string();
        std::fs::write(&first_path, STORAGE_DENY).unwrap();
        std::fs::write(&second_path, STORAGE_DENY).unwrap();
        let cfg = RuntimeConfig {
            storage_rules_by_target: std::collections::BTreeMap::from([
                ("first".to_owned(), first_path.clone()),
                ("second".to_owned(), second_path.clone()),
            ]),
            storage_buckets_by_target: std::collections::BTreeMap::from([
                ("first".to_owned(), vec!["first.test".to_owned()]),
                ("second".to_owned(), vec!["second.test".to_owned()]),
            ]),
            ..RuntimeConfig::default()
        };
        let loaded =
            load_storage_rules_registry(&cfg, &mut RulesCompilationCache::default()).unwrap();
        let first = &loaded.watched[0].1;
        let second = &loaded.watched[1].1;
        assert!(!Arc::ptr_eq(first, second));
        assert!(Arc::ptr_eq(
            first.snapshot().unwrap().ruleset.as_ref().unwrap(),
            second.snapshot().unwrap().ruleset.as_ref().unwrap(),
        ));
        assert_eq!(first.replace_source(STORAGE_ALLOW).unwrap(), 1);
        assert_eq!(
            second.snapshot().unwrap().source.as_deref(),
            Some(STORAGE_DENY)
        );
        assert_eq!(second.snapshot().unwrap().generation(), 0);

        std::fs::write(&second_path, "invalid rules").unwrap();
        let Err(error) = load_storage_rules_registry(&cfg, &mut RulesCompilationCache::default())
        else {
            panic!("invalid second target must fail startup");
        };
        assert_eq!(
            error,
            format!(
                "storage rules source {second_path} does not parse: {}",
                LoadedRules::from_source("invalid rules").unwrap_err()
            )
        );
        std::fs::remove_file(&second_path).unwrap();
        let Err(error) = load_storage_rules_registry(&cfg, &mut RulesCompilationCache::default())
        else {
            panic!("missing second target must fail startup");
        };
        assert!(error.starts_with(&format!("storage rules source {second_path}: ")));
    }

    /// A scratch directory removed when the test ends, also when an assertion fails first.
    struct Scratch(std::path::PathBuf);

    impl std::ops::Deref for Scratch {
        type Target = std::path::Path;

        fn deref(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl AsRef<std::path::Path> for Scratch {
        fn as_ref(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn scratch(name: &str) -> Scratch {
        let dir =
            std::env::temp_dir().join(format!("fireemu-reload-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }

    fn write_rules_generation(
        path: &std::path::Path,
        source: &str,
        modified: std::time::SystemTime,
    ) {
        std::fs::write(path, source).unwrap();
        std::fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(modified))
            .unwrap();
    }

    fn index_backend(indexes: &str) -> Arc<LocalBackend> {
        let gateway = Gateway {
            enforce_limits: true,
            ctx: PlanningContext {
                edition: FirestoreEdition::Standard,
                api_mode: FirestoreApiMode::Native,
                policy: IndexValidationPolicy::Production,
            },
            indexes: IndexSet::default(),
        };
        let backend = Arc::new(LocalBackend::new(
            gateway,
            Arc::new(Mutex::new(VirtualClock::new(LogicalInstant::UNIX_EPOCH))),
            7,
        ));
        backend.replace_database_indexes(
            "staging",
            control::parse_indexes("indexes", indexes, control::IndexFileChecks::Deploy).unwrap(),
        );
        backend
    }

    fn write_index_generation(
        path: &std::path::Path,
        bytes: &[u8],
        modified: std::time::SystemTime,
    ) {
        std::fs::write(path, bytes).unwrap();
        std::fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(modified))
            .unwrap();
    }

    async fn wait_for_index_collection(backend: &Arc<LocalBackend>, collection: &str) {
        tokio::time::timeout(std::time::Duration::from_secs(4), async {
            loop {
                if backend
                    .indexes_for_database("staging")
                    .composites()
                    .first()
                    .is_some_and(|index| index.collection_group.as_str() == collection)
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the valid index generation should reload");
    }

    #[test]
    fn rules_reload_checks_content_when_file_metadata_is_unchanged() {
        let stamp = WatchedFileStamp {
            len: 42,
            modified_nanos: 7,
        };

        assert!(watched_file_changed(Some(stamp), Some(1), stamp, 2));
        assert!(!watched_file_changed(Some(stamp), Some(1), stamp, 1));
    }

    #[test]
    fn config_without_schema_version_rejects_canonical_keys_on_every_input_path() {
        let dir = scratch("missing-schema-version");
        let source = dir.join("settings.json");
        let canonical = dir.join("fireemu.json");
        std::fs::write(
            &canonical,
            r#"{"schemaVersion":1,"firebaseJson":"settings.json"}"#,
        )
        .unwrap();
        let inputs = [
            RawOptions {
                config_path: Some(source.clone()),
                ..RawOptions::default()
            },
            RawOptions {
                firebase_json: Some(source.clone()),
                ..RawOptions::default()
            },
            RawOptions {
                config_path: Some(canonical),
                ..RawOptions::default()
            },
        ];
        let mut cases = vec![
            (
                serde_json::json!({"auth":{"logActionCodes":false}}),
                "auth.logActionCodes",
            ),
            (serde_json::json!({"auth":{"enabled":null}}), "auth.enabled"),
            (
                serde_json::json!({"auth":{"projectIssuer":null}}),
                "auth.projectIssuer",
            ),
            (
                serde_json::json!({"auth":{"idTokenSigning":null}}),
                "auth.idTokenSigning",
            ),
            (
                serde_json::json!({"auth":{"secretMaterialization":null}}),
                "auth.secretMaterialization",
            ),
            (
                serde_json::json!({"auth":{"forwardInboundCredentials":null}}),
                "auth.forwardInboundCredentials",
            ),
            (
                serde_json::json!({"auth":{"improvedEmailPrivacy":null}}),
                "auth.improvedEmailPrivacy",
            ),
            (
                serde_json::json!({"auth":{"totp":{"periodSeconds":30}}}),
                "auth.totp",
            ),
            (
                serde_json::json!({"auth":{"totp":{"bogusKey":1}}}),
                "auth.totp",
            ),
            (serde_json::json!({"auth":{"totp":null}}), "auth.totp"),
        ];
        for key in [
            "firebaseJson",
            "profile",
            "bind",
            "projects",
            "limits",
            "rules",
            "appCheck",
            "events",
            "eventarc",
            "scheduler",
            "trace",
            "daemon",
        ] {
            cases.push((serde_json::json!({key: null}), key));
        }
        for (json, key) in cases {
            std::fs::write(&source, json.to_string()).unwrap();
            for raw in &inputs {
                let err = load_project_config(raw, &Selection::default()).unwrap_err();
                assert_eq!(err.code, 1);
                let message = err.message;
                assert!(message.contains("settings.json"), "{message}");
                assert!(message.contains(key), "{message}");
                assert!(message.contains("add \"schemaVersion\": 1"), "{message}");
            }
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn config_without_schema_version_preserves_firebase_sections_and_filenames() {
        let dir = scratch("firebase-schema-compatibility");
        // Format detection is based on content, even when the filename says fireemu.
        let source = dir.join("fireemu.json");
        let canonical = dir.join("canonical.json");
        std::fs::write(
            &canonical,
            r#"{"schemaVersion":1,"firebaseJson":"fireemu.json"}"#,
        )
        .unwrap();
        for providers in [
            serde_json::json!({"oidc":[{"name":"oidc.firebase-deploy","clientId":"deploy-client","issuer":"https://issuer.test"}]}),
            // firebase-tools 15.28.2 lib/deploy/auth/deploy.js reads these deployment fields.
            serde_json::json!({"anonymous":true,"emailPassword":true,"googleSignIn":{"oAuthBrandDisplayName":"Fixture","supportEmail":"support@example.test","authorizedRedirectUris":["https://fixture.test/__/auth/handler"]}}),
            serde_json::Value::Null,
            serde_json::json!("deployment-extension"),
        ] {
            std::fs::write(
                &source,
                serde_json::json!({
                    "$schema":"https://example.com/firebase.schema.json",
                    "emulators":{"auth":{"port":9199}},
                    "firestore":{"rules":"firestore.rules"},
                    "storage":{"rules":"storage.rules"},
                    "functions":{"source":"functions"},
                    "hosting":{"public":"dist"},
                    "auth":{"providers":providers},
                    "customMetadata":{"profile":"strict","auth":{"totp":{}}}
                })
                .to_string(),
            )
            .unwrap();
            for raw in [
                RawOptions {
                    config_path: Some(source.clone()),
                    ..RawOptions::default()
                },
                RawOptions {
                    firebase_json: Some(source.clone()),
                    ..RawOptions::default()
                },
                RawOptions {
                    config_path: Some(canonical.clone()),
                    ..RawOptions::default()
                },
            ] {
                let (cfg, _, _) = load_project_config(&raw, &Selection::default())
                    .unwrap_or_else(|e| panic!("{}", e.message));
                assert!(cfg.http_addr.ends_with(":9199"));
                assert_eq!(
                    cfg.auth_provider_seeds,
                    fireemu_core_auth::store::ProviderConfigSeeds::default()
                );
            }
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn config_with_schema_version_still_uses_canonical_validation() {
        let dir = scratch("canonical-schema-validation");
        let source = dir.join("firebase.json");
        let raw = RawOptions {
            config_path: Some(source.clone()),
            ..RawOptions::default()
        };
        for version in [
            serde_json::json!(null),
            serde_json::json!(0),
            serde_json::json!("1"),
        ] {
            std::fs::write(
                &source,
                serde_json::json!({"schemaVersion":version,"profile":"strict"}).to_string(),
            )
            .unwrap();
            let err = load_project_config(&raw, &Selection::default()).unwrap_err();
            assert!(
                err.message.contains("schemaVersion must be 1"),
                "{}",
                err.message
            );
        }
        std::fs::write(
            &source,
            r#"{"schemaVersion":1,"auth":{"totp":{"bogusKey":1}}}"#,
        )
        .unwrap();
        let err = load_project_config(&raw, &Selection::default()).unwrap_err();
        assert!(
            err.message
                .contains("unknown config key auth.totp.bogusKey"),
            "{}",
            err.message
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_world_hosting_roots_option_is_private_to_owned_start() {
        let flag = "--test-world-hosting-roots";
        for topic in [
            help::Topic::Up,
            help::Topic::Exec,
            help::Topic::Capabilities,
        ] {
            assert!(!help::command_help(topic).contains(flag));
        }
        for ownership in [
            &[][..],
            &["--owner-stdin"][..],
            &["--ready-file", "ready.json"][..],
        ] {
            let args: Vec<_> = [flag, "roots.json"]
                .into_iter()
                .chain(ownership.iter().copied())
                .map(str::to_owned)
                .collect();
            let error = parse_options(&args, OptionContext::Start).err().unwrap();
            assert_eq!(error.code, 2);
            assert!(error
                .message
                .contains("requires up with --owner-stdin and --ready-file"));
        }
        let args = [
            flag,
            "roots.json",
            "--owner-stdin",
            "--ready-file",
            "ready.json",
        ]
        .map(str::to_owned);
        for context in [OptionContext::Exec, OptionContext::Inspect] {
            let error = parse_options(&args, context).err().unwrap();
            assert_eq!(error.code, 2);
            assert_eq!(error.message, format!("unknown argument {flag}"));
        }
    }

    #[test]
    fn unpinned_clock_start_preserves_subsecond_wall_time() {
        // A multiple of 100 ns: Windows keeps SystemTime in 100 ns ticks, so a finer instant
        // would already be truncated when the wall time is built, before the conversion runs.
        let wall_time = std::time::UNIX_EPOCH
            .checked_add(std::time::Duration::new(1_800_000_000, 123_456_700))
            .unwrap();

        assert_eq!(
            logical_system_time(wall_time),
            LogicalInstant::from_nanos(1_800_000_000_123_456_700)
        );
    }

    #[test]
    fn runtime_thread_counts_are_bounded_and_explicit_overrides_are_validated() {
        assert_eq!(runtime_thread_counts(32, None, None).unwrap(), (4, 64));
        assert_eq!(runtime_thread_counts(2, None, None).unwrap(), (2, 64));
        assert_eq!(
            runtime_thread_counts(32, Some("7"), Some("96")).unwrap(),
            (7, 96)
        );
        assert!(runtime_thread_counts(8, Some("0"), None).is_err());
        assert!(runtime_thread_counts(8, None, Some("513")).is_err());
        assert!(runtime_thread_counts(8, Some("many"), None).is_err());
    }

    proptest::proptest! {
        #[test]
        fn ui_port_selection_preserves_numeric_ports_and_last_flag_wins(port in proptest::prelude::any::<u16>()) {
            for context in [OptionContext::Start, OptionContext::Exec] {
                for (values, expected_port, enabled) in [
                    (vec!["auto".to_owned()], 0, true),
                    (vec!["auto".to_owned(), port.to_string()], port, port != 0),
                    (vec![port.to_string(), "auto".to_owned()], 0, true),
                    (vec!["auto".to_owned(), "0".to_owned()], 0, false),
                ] {
                    let args: Vec<String> = values.into_iter().flat_map(|value| ["--ui-port".to_owned(), value]).collect();
                    let raw = parse_raw_options(&args, context).unwrap_or_else(|error| panic!("{}", error.message));
                    let mut cfg = RuntimeConfig::default();
                    apply_port_overrides(&mut cfg, &raw);
                    proptest::prop_assert_eq!(cfg.ui_enabled, enabled);
                    proptest::prop_assert!(cfg.ui_addr_explicit);
                    proptest::prop_assert_eq!(cfg.ui_addr.rsplit_once(':').unwrap().1, expected_port.to_string());
                }
            }
        }
    }

    proptest::proptest! {
        #[test]
        fn hub_port_selection_preserves_numeric_zero_and_last_flag_wins(port in proptest::prelude::any::<u16>()) {
            for context in [OptionContext::Start, OptionContext::Exec, OptionContext::Inspect] {
                for (values, expected_port, automatic) in [
                    (vec!["auto".to_owned()], 0, true),
                    (vec!["auto".to_owned(), port.to_string()], port, false),
                    (vec![port.to_string(), "auto".to_owned()], 0, true),
                    (vec!["auto".to_owned(), "0".to_owned()], 0, false),
                ] {
                    let args: Vec<String> = values.into_iter().flat_map(|value| ["--hub-port".to_owned(), value]).collect();
                    let raw = parse_raw_options(&args, context).unwrap_or_else(|error| panic!("{}", error.message));
                    let mut cfg = RuntimeConfig::default();
                    apply_port_overrides(&mut cfg, &raw);
                    proptest::prop_assert_eq!(cfg.hub_auto_port, automatic);
                    proptest::prop_assert!(cfg.hub_addr_explicit);
                    proptest::prop_assert_eq!(cfg.hub_addr.rsplit_once(':').unwrap().1, expected_port.to_string());
                }
            }
        }
    }

    proptest::proptest! {
        #[test]
        fn hosting_port_override_preserves_configured_host(port in proptest::prelude::any::<u16>()) {
            for host in ["[::1]", "127.0.0.2", "192.168.1.10"] {
                let mut cfg = RuntimeConfig { hosting_addr: format!("{host}:5000"), ..RuntimeConfig::default() };
                let raw = parse_raw_options(&["--hosting-port".to_owned(), port.to_string()], OptionContext::Start).unwrap_or_else(|error| panic!("{}",error.message));
                apply_port_overrides(&mut cfg, &raw);
                proptest::prop_assert_eq!(cfg.hosting_addr, format!("{host}:{port}"));
                proptest::prop_assert!(cfg.hosting_addr_explicit);
            }
        }
    }

    #[test]
    fn support_service_cli_ports_override_configured_addresses() {
        let mut cfg = RuntimeConfig {
            eventarc_addr: "localhost:9300".to_owned(),
            tasks_addr: "localhost:9500".to_owned(),
            ..RuntimeConfig::default()
        };
        let raw = RawOptions {
            eventarc_port: Some(9301),
            tasks_port: Some(9501),
            ..RawOptions::default()
        };

        apply_port_overrides(&mut cfg, &raw);

        assert_eq!(cfg.eventarc_addr, "localhost:9301");
        assert!(cfg.eventarc_enabled);
        assert!(cfg.eventarc_addr_explicit);
        assert_eq!(cfg.tasks_addr, "localhost:9501");
        assert!(cfg.tasks_enabled);
        assert!(cfg.tasks_addr_explicit);
    }

    #[tokio::test]
    async fn a_selected_product_wins_a_port_shared_with_the_default_hub() {
        let only = Selection {
            firestore: true,
            auth: false,
            storage: false,
            hosting: false,
            functions: false,
            eventarc: false,
            tasks: false,
            pubsub: false,
            database: false,
            appcheck: false,
            explicit: true,
            functions_codebase: None,
        };
        let mut last_error = None;
        for _ in 0..32 {
            let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = probe.local_addr().unwrap().to_string();
            drop(probe);
            let cfg = RuntimeConfig {
                firestore_addr: addr.clone(),
                hub_addr: addr,
                hub_addr_explicit: false,
                logging_enabled: false,
                ..RuntimeConfig::default()
            };
            match bind_listeners(&cfg, &only).await {
                Ok(listeners) => {
                    assert!(listeners.firestore.is_some());
                    assert!(listeners.hub.is_none());
                    return;
                }
                Err(error) => last_error = Some(error),
            }
        }
        panic!(
            "could not reacquire any freshly selected loopback port: {}",
            last_error.unwrap_or_else(|| "no bind attempt was made".to_owned())
        );
    }

    #[tokio::test]
    async fn rules_reload_publishes_only_a_valid_complete_generation() {
        let dir = scratch("rules");
        let path = dir.join("firestore.rules");
        std::fs::write(&path, RULES_ONE).unwrap();
        let rules = Arc::new(RulesetSlot::new(
            LoadedRules::from_source(RULES_ONE).unwrap(),
        ));
        let barrier = Arc::new(fireemu_core_session::barrier::AdmissionBarrier::new());
        start_rules_reload_supervisor(
            path.display().to_string(),
            "Firestore rules",
            &rules,
            &barrier,
        );

        std::fs::write(&path, "not a rules program").unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(1_300)).await;
        assert_eq!(rules.snapshot().unwrap().source.as_deref(), Some(RULES_ONE));

        let hostile_condition = vec!["true"; 30_000].join(" && ");
        let hostile = format!(
            "rules_version = '2'; service cloud.firestore {{ match /databases/{{database}}/documents {{ match /{{document=**}} {{ allow read: if {hostile_condition}; }} }} }}"
        );
        std::fs::write(&path, hostile).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(1_300)).await;
        assert_eq!(rules.snapshot().unwrap().source.as_deref(), Some(RULES_ONE));

        std::fs::write(&path, RULES_TWO).unwrap();
        for _ in 0..30 {
            if rules.snapshot().unwrap().source.as_deref() == Some(RULES_TWO) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert_eq!(rules.snapshot().unwrap().source.as_deref(), Some(RULES_TWO));
        drop(rules);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn rules_reload_publishes_a_file_created_after_supervisor_start() {
        let dir = scratch("rules-created-later");
        let path = dir.join("firestore.rules");
        let rules = Arc::new(RulesetSlot::new(
            LoadedRules::from_source(RULES_ONE).unwrap(),
        ));
        let barrier = Arc::new(fireemu_core_session::barrier::AdmissionBarrier::new());
        start_rules_reload_supervisor(
            path.display().to_string(),
            "Firestore rules",
            &rules,
            &barrier,
        );

        std::fs::write(&path, RULES_TWO).unwrap();
        for _ in 0..30 {
            if rules.snapshot().unwrap().source.as_deref() == Some(RULES_TWO) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert_eq!(rules.snapshot().unwrap().source.as_deref(), Some(RULES_TWO));
        drop(rules);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn rules_reload_reconciles_file_changed_before_supervisor_start() {
        let dir = scratch("rules-before-supervisor");
        let path = dir.join("firestore.rules");
        std::fs::write(&path, RULES_TWO).unwrap();
        let rules = Arc::new(RulesetSlot::new(
            LoadedRules::from_source(RULES_ONE).unwrap(),
        ));
        let barrier = Arc::new(fireemu_core_session::barrier::AdmissionBarrier::new());
        start_rules_reload_supervisor(
            path.to_string_lossy().into_owned(),
            "Firestore rules",
            &rules,
            &barrier,
        );

        tokio::time::timeout(std::time::Duration::from_secs(4), async {
            loop {
                if rules.snapshot().unwrap().source.as_deref() == Some(RULES_TWO) {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the file present before supervisor start should reconcile");
        drop(rules);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn canonical_rules_reload_when_firebase_declares_only_indexes() {
        let dir = scratch("canonical_rules_reload_when_firebase_declares_only_indexes");
        let path = dir.join("firestore.rules");
        std::fs::write(&path, RULES_ONE).unwrap();
        let mut cfg = RuntimeConfig::from_json(&serde_json::json!({
            "schemaVersion": 1, "rules": {"source": path}
        }))
        .unwrap();
        cfg.apply_firebase_json(
            &serde_json::json!({"firestore": {"indexes": "unused.indexes.json"}}),
            &dir,
            &Selection::default(),
        )
        .unwrap();
        let rules = Arc::new(RulesetSlot::new(
            LoadedRules::from_source(RULES_ONE).unwrap(),
        ));
        let backend = index_backend(INDEXES_ONE);
        let barrier = backend.barrier();
        let storage = LoadedStorageRules {
            registry: Arc::new(
                fireemu_adapter_http::storage::StorageRulesRegistry::per_bucket(
                    std::collections::BTreeMap::new(),
                ),
            ),
            watched: Vec::new(),
        };
        let starts = plan::ServiceStarts::resolve(&cfg, &Selection::default()).unwrap();
        start_firestore_config_reload_supervisors(
            &cfg,
            &starts,
            &backend,
            &rules,
            &std::collections::BTreeMap::new(),
            &storage,
            &barrier,
        );
        std::fs::write(&path, RULES_TWO).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(4), async {
            loop {
                if rules.snapshot().unwrap().source.as_deref() == Some(RULES_TWO) {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the retained canonical file should reload after an edit");
    }

    #[tokio::test]
    async fn canonical_indexes_reload_when_firebase_declares_only_rules() {
        let dir = scratch("canonical_indexes_reload_when_firebase_declares_only_rules");
        let path = dir.join("firestore.indexes.json");
        std::fs::write(&path, INDEXES_ONE).unwrap();
        let mut cfg = RuntimeConfig::from_json(&serde_json::json!({
            "schemaVersion": 1, "firestore": {"indexFile": path}
        }))
        .unwrap();
        cfg.apply_firebase_json(
            &serde_json::json!({"firestore": {"rules": "unused.rules"}}),
            &dir,
            &Selection::default(),
        )
        .unwrap();
        let rules = Arc::new(RulesetSlot::new(
            LoadedRules::from_source(RULES_ONE).unwrap(),
        ));
        let backend = index_backend(INDEXES_ONE);
        let barrier = backend.barrier();
        let storage = LoadedStorageRules {
            registry: Arc::new(
                fireemu_adapter_http::storage::StorageRulesRegistry::per_bucket(
                    std::collections::BTreeMap::new(),
                ),
            ),
            watched: Vec::new(),
        };
        let starts = plan::ServiceStarts::resolve(&cfg, &Selection::default()).unwrap();
        start_firestore_config_reload_supervisors(
            &cfg,
            &starts,
            &backend,
            &rules,
            &std::collections::BTreeMap::new(),
            &storage,
            &barrier,
        );
        std::fs::write(&path, INDEXES_TWO).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(4), async {
            loop {
                if backend
                    .indexes_for_database("(default)")
                    .composites()
                    .first()
                    .is_some_and(|index| index.collection_group.as_str() == "other")
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the retained canonical file should reload after an edit");
    }

    #[tokio::test]
    async fn storage_target_reload_changes_only_its_own_bucket_group() {
        let dir = scratch("storage-target-isolation");
        let public_path = dir.join("public.rules");
        let private_path = dir.join("private.rules");
        std::fs::write(&public_path, STORAGE_DENY).unwrap();
        std::fs::write(&private_path, STORAGE_DENY).unwrap();
        let public = Arc::new(RulesetSlot::new(
            LoadedRules::from_source(STORAGE_DENY).unwrap(),
        ));
        let private = Arc::new(RulesetSlot::new(
            LoadedRules::from_source(STORAGE_DENY).unwrap(),
        ));
        let loaded = LoadedStorageRules {
            registry: Arc::new(
                fireemu_adapter_http::storage::StorageRulesRegistry::per_bucket(
                    std::collections::BTreeMap::from([
                        ("public.example.test".to_owned(), public.clone()),
                        ("private.example.test".to_owned(), private.clone()),
                    ]),
                ),
            ),
            watched: vec![
                (public_path.to_string_lossy().into_owned(), public.clone()),
                (private_path.to_string_lossy().into_owned(), private.clone()),
            ],
        };
        let barrier = Arc::new(fireemu_core_session::barrier::AdmissionBarrier::new());
        let default_cfg = RuntimeConfig::default();
        let starts = plan::ServiceStarts::resolve(&default_cfg, &Selection::default()).unwrap();
        start_firestore_config_reload_supervisors(
            &default_cfg,
            &starts,
            &Arc::new(LocalBackend::new(
                Gateway {
                    enforce_limits: true,
                    ctx: PlanningContext {
                        edition: FirestoreEdition::Standard,
                        api_mode: FirestoreApiMode::Native,
                        policy: IndexValidationPolicy::Production,
                    },
                    indexes: IndexSet::default(),
                },
                Arc::new(Mutex::new(VirtualClock::new(
                    LogicalInstant::from_unix_seconds(1_788_004_860),
                ))),
                7,
            )),
            &Arc::new(RulesetSlot::default()),
            &std::collections::BTreeMap::new(),
            &loaded,
            &barrier,
        );

        std::fs::write(&public_path, STORAGE_ALLOW).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(4), async {
            loop {
                if public.snapshot().unwrap().source.as_deref() == Some(STORAGE_ALLOW) {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the public target should reload");
        assert_eq!(
            private.snapshot().unwrap().source.as_deref(),
            Some(STORAGE_DENY)
        );
    }

    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn named_firestore_rules_reload_isolated_from_default_database() {
        let dir = scratch("named-rules-isolation");
        let default_path = dir.join("default.rules");
        let named_path = dir.join("named.rules");
        std::fs::write(&default_path, RULES_ONE).unwrap();
        std::fs::write(&named_path, RULES_ONE).unwrap();

        let gateway = Gateway {
            enforce_limits: true,
            ctx: PlanningContext {
                edition: FirestoreEdition::Standard,
                api_mode: FirestoreApiMode::Native,
                policy: IndexValidationPolicy::Production,
            },
            indexes: IndexSet::default(),
        };
        let backend = Arc::new(LocalBackend::new(
            gateway,
            Arc::new(Mutex::new(VirtualClock::new(LogicalInstant::UNIX_EPOCH))),
            7,
        ));
        let default_rules = Arc::new(RulesetSlot::new(
            LoadedRules::from_source(RULES_ONE).unwrap(),
        ));
        let named_rules = Arc::new(RulesetSlot::new(
            LoadedRules::from_source(RULES_ONE).unwrap(),
        ));
        let database_rules =
            std::collections::BTreeMap::from([("staging".to_owned(), named_rules.clone())]);
        let cfg = RuntimeConfig {
            firestore_databases: std::collections::BTreeMap::from([
                (
                    fireemu_core_types::ids::DatabaseId::DEFAULT.to_owned(),
                    crate::config::FirestoreDatabaseFiles {
                        rules: Some(default_path.display().to_string()),
                        indexes: None,
                    },
                ),
                (
                    "staging".to_owned(),
                    crate::config::FirestoreDatabaseFiles {
                        rules: Some(named_path.display().to_string()),
                        indexes: None,
                    },
                ),
            ]),
            ..RuntimeConfig::default()
        };
        let loaded_storage = LoadedStorageRules {
            registry: Arc::new(fireemu_adapter_http::storage::StorageRulesRegistry::global(
                Arc::new(RulesetSlot::default()),
            )),
            watched: Vec::new(),
        };
        let barrier = Arc::new(fireemu_core_session::barrier::AdmissionBarrier::new());
        let starts = plan::ServiceStarts::resolve(&cfg, &Selection::default()).unwrap();
        start_firestore_config_reload_supervisors(
            &cfg,
            &starts,
            &backend,
            &default_rules,
            &database_rules,
            &loaded_storage,
            &barrier,
        );
        let auth = Arc::new(Mutex::new(AuthStore::new(
            "demo-app",
            fireemu_core_types::determinism::SplitMix64::new(7),
            fireemu_core_auth::mfa::TotpPolicy::default(),
        )));
        let clock = Arc::new(Mutex::new(VirtualClock::new(LogicalInstant::UNIX_EPOCH)));
        let enforcer =
            fireemu_adapter_grpc::rules::RulesEnforcer::new(default_rules.clone(), auth, clock)
                .with_database_rules(database_rules);
        let project = fireemu_core_types::ids::ProjectId::try_new("demo-app").unwrap();
        let authorize = |database: &str| {
            let database_id = fireemu_core_types::ids::DatabaseId::try_new(database).unwrap();
            let path = fireemu_core_firestore::path::DocumentPath::parse(
                &project,
                &database_id,
                "items/a",
            )
            .unwrap();
            let reader = fireemu_adapter_grpc::rules::LatestReader {
                backend: backend.clone(),
                parent: fireemu_adapter_grpc::decode::Parent {
                    project: project.clone(),
                    database: database_id,
                    document: None,
                },
            };
            enforcer
                .authorize_get(
                    &fireemu_adapter_grpc::rules::Principal::Anonymous,
                    &path,
                    None,
                    &reader,
                )
                .is_ok()
        };

        assert!(authorize("(default)"));
        assert!(authorize("staging"));
        std::fs::write(&named_path, RULES_DENY_READ).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(4), async {
            loop {
                if named_rules.snapshot().unwrap().source.as_deref() == Some(RULES_DENY_READ) {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("named rules should reload");
        assert!(authorize("(default)"));
        assert!(!authorize("staging"));

        let deny_generation = named_rules.snapshot().unwrap().generation();
        let deny_mtime = std::fs::metadata(&named_path).unwrap().modified().unwrap();
        let named_path_string = named_path.display().to_string();
        let scans_before_malformed = rules_reload_scan_count(&named_path_string);
        std::fs::write(&named_path, "malformed rules").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&named_path)
            .unwrap()
            .set_times(
                std::fs::FileTimes::new()
                    .set_modified(deny_mtime + std::time::Duration::from_secs(1)),
            )
            .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(4), async {
            loop {
                if rules_reload_scan_count(&named_path_string) > scans_before_malformed {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the malformed named generation should be scanned");
        assert!(authorize("(default)"));
        assert!(!authorize("staging"));

        write_rules_generation(&named_path, RULES_DENY_READ, deny_mtime);
        tokio::time::timeout(std::time::Duration::from_secs(4), async {
            loop {
                if named_rules.snapshot().unwrap().generation() > deny_generation {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the malformed named generation should be observed and retained");
        assert!(!authorize("staging"));

        std::fs::write(&named_path, RULES_ONE).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(4), async {
            loop {
                if named_rules.snapshot().unwrap().source.as_deref() == Some(RULES_ONE) {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("named rules should recover");
        assert!(authorize("(default)"));
        assert!(authorize("staging"));
        drop(enforcer);
        drop(default_rules);
        drop(named_rules);
        drop(backend);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn global_storage_file_keeps_reloading_after_a_control_update() {
        let dir = scratch("storage-global-control-reload");
        let path = dir.join("storage.rules");
        std::fs::write(&path, STORAGE_DENY).unwrap();
        let slot = Arc::new(RulesetSlot::new(
            LoadedRules::from_source(STORAGE_DENY).unwrap(),
        ));
        let loaded = LoadedStorageRules {
            registry: Arc::new(fireemu_adapter_http::storage::StorageRulesRegistry::global(
                slot.clone(),
            )),
            watched: vec![(path.to_string_lossy().into_owned(), slot.clone())],
        };
        let barrier = Arc::new(fireemu_core_session::barrier::AdmissionBarrier::new());
        start_rules_reload_supervisor(
            path.to_string_lossy().into_owned(),
            "Storage rules",
            &slot,
            &barrier,
        );

        loaded.registry.replace_source(STORAGE_ALLOW).unwrap();
        assert_eq!(
            loaded
                .registry
                .global_snapshot()
                .unwrap()
                .unwrap()
                .source
                .as_deref(),
            Some(STORAGE_ALLOW)
        );
        std::fs::write(&path, STORAGE_WRITE).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(4), async {
            loop {
                if slot.snapshot().unwrap().source.as_deref() == Some(STORAGE_WRITE) {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the configured Storage file should keep reloading");
        assert_eq!(
            loaded
                .registry
                .global_snapshot()
                .unwrap()
                .unwrap()
                .source
                .as_deref(),
            Some(STORAGE_WRITE)
        );
    }

    #[tokio::test]
    async fn index_reload_retries_equal_length_malformed_json_and_recovers() {
        assert_eq!(INDEXES_ONE.len(), INDEXES_TWO.len());
        let dir = scratch("indexes-equal-length-malformed-json");
        let path = dir.join("firestore.indexes.json");
        std::fs::write(&path, INDEXES_ONE).unwrap();
        let original_mtime = std::fs::metadata(&path).unwrap().modified().unwrap();
        let backend = index_backend(INDEXES_ONE);
        start_index_reload_supervisor(
            path.display().to_string(),
            "staging".to_owned(),
            &backend,
            control::IndexFileChecks::Deploy,
            None,
        );

        let mut malformed = INDEXES_TWO.as_bytes().to_vec();
        let array_start = malformed.iter().position(|byte| *byte == b'[').unwrap();
        malformed[array_start] = b'{';
        write_index_generation(&path, &malformed, original_mtime);
        tokio::time::sleep(std::time::Duration::from_millis(1_300)).await;
        assert_eq!(
            backend.indexes_for_database("staging").composites()[0]
                .collection_group
                .as_str(),
            "items"
        );

        write_index_generation(&path, INDEXES_TWO.as_bytes(), original_mtime);
        wait_for_index_collection(&backend, "other").await;
        drop(backend);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn index_reload_retries_equal_length_invalid_utf8_and_recovers() {
        assert_eq!(INDEXES_ONE.len(), INDEXES_TWO.len());
        let dir = scratch("indexes-equal-length-invalid-utf8");
        let path = dir.join("firestore.indexes.json");
        std::fs::write(&path, INDEXES_ONE).unwrap();
        let original_mtime = std::fs::metadata(&path).unwrap().modified().unwrap();
        let backend = index_backend(INDEXES_ONE);
        start_index_reload_supervisor(
            path.display().to_string(),
            "staging".to_owned(),
            &backend,
            control::IndexFileChecks::Deploy,
            None,
        );

        let mut invalid_utf8 = INDEXES_TWO.as_bytes().to_vec();
        invalid_utf8[0] = 0xff;
        write_index_generation(&path, &invalid_utf8, original_mtime);
        tokio::time::sleep(std::time::Duration::from_millis(1_300)).await;
        assert_eq!(
            backend.indexes_for_database("staging").composites()[0]
                .collection_group
                .as_str(),
            "items"
        );

        write_index_generation(&path, INDEXES_TWO.as_bytes(), original_mtime);
        wait_for_index_collection(&backend, "other").await;
        drop(backend);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A generation `firebase deploy` would refuse (a single-field composite index) is not loaded
    /// under the strict checks: the previous indexes stay in force and a later valid generation
    /// still reloads. The emulator profile's checks load it.
    #[tokio::test]
    async fn index_reload_keeps_the_previous_indexes_when_deploy_would_refuse_the_file() {
        const SINGLE_FIELD: &str = r#"{"indexes":[{"collectionGroup":"single","queryScope":"COLLECTION","fields":[{"fieldPath":"a","order":"ASCENDING"}]}],"fieldOverrides":[]}"#;
        for (checks, reloaded) in [
            (control::IndexFileChecks::Deploy, false),
            (control::IndexFileChecks::Emulator, true),
        ] {
            let dir = scratch(if reloaded {
                "indexes-refused-lenient"
            } else {
                "indexes-refused-strict"
            });
            let path = dir.join("firestore.indexes.json");
            std::fs::write(&path, INDEXES_ONE).unwrap();
            let backend = index_backend(INDEXES_ONE);
            start_index_reload_supervisor(
                path.display().to_string(),
                "staging".to_owned(),
                &backend,
                checks,
                None,
            );
            std::fs::write(&path, SINGLE_FIELD).unwrap();
            if reloaded {
                wait_for_index_collection(&backend, "single").await;
            } else {
                tokio::time::sleep(std::time::Duration::from_millis(1_800)).await;
                assert_eq!(
                    backend.indexes_for_database("staging").composites()[0]
                        .collection_group
                        .as_str(),
                    "items"
                );
                std::fs::write(&path, INDEXES_TWO).unwrap();
                wait_for_index_collection(&backend, "other").await;
            }
            drop(backend);
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[tokio::test]
    async fn index_reload_recovers_from_malformed_json_with_changed_metadata() {
        assert_eq!(INDEXES_ONE.len(), INDEXES_TWO.len());
        let dir = scratch("indexes-malformed-json");
        let path = dir.join("firestore.indexes.json");
        std::fs::write(&path, INDEXES_ONE).unwrap();
        let backend = index_backend(INDEXES_ONE);
        start_index_reload_supervisor(
            path.display().to_string(),
            "staging".to_owned(),
            &backend,
            control::IndexFileChecks::Deploy,
            None,
        );

        let mut malformed = INDEXES_TWO.as_bytes().to_vec();
        let array_start = malformed.iter().position(|byte| *byte == b'[').unwrap();
        malformed[array_start] = b'{';
        std::fs::write(&path, malformed).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(1_300)).await;
        assert_eq!(
            backend.indexes_for_database("staging").composites()[0]
                .collection_group
                .as_str(),
            "items"
        );

        std::fs::write(&path, INDEXES_TWO).unwrap();
        wait_for_index_collection(&backend, "other").await;
        drop(backend);
        let _ = std::fs::remove_dir_all(dir);
    }

    async fn wait_for_ttl(backend: &Arc<LocalBackend>, collection: &str, present: bool) {
        let collection = fireemu_core_types::ids::CollectionId::try_new(collection).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(4), async {
            loop {
                if backend
                    .ttl_policy("demo-app", "staging", &collection)
                    .is_some()
                    == present
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the index generation should reload its TTL policies");
    }

    #[tokio::test]
    async fn index_reload_follows_the_declared_ttl_policies_and_keeps_the_last_good_ones() {
        let dir = scratch("indexes-ttl");
        let path = dir.join("firestore.indexes.json");
        let declared = |ttl: &str| {
            format!(
                r#"{{"indexes":[],"fieldOverrides":[{{"collectionGroup":"sessions","fieldPath":"expireAt","ttl":{ttl},"indexes":[]}}]}}"#
            )
        };
        std::fs::write(&path, declared("false")).unwrap();
        let backend = index_backend(&declared("false"));
        start_index_reload_supervisor(
            path.display().to_string(),
            "staging".to_owned(),
            &backend,
            control::IndexFileChecks::Deploy,
            None,
        );
        wait_for_ttl(&backend, "sessions", false).await;

        std::fs::write(&path, declared("true")).unwrap();
        wait_for_ttl(&backend, "sessions", true).await;

        // A generation that names two TTL fields of one collection group is refused as a
        // whole, and the last good policies stay in force.
        std::fs::write(
            &path,
            r#"{"indexes":[],"fieldOverrides":[{"collectionGroup":"sessions","fieldPath":"a","ttl":true,"indexes":[]},{"collectionGroup":"sessions","fieldPath":"b","ttl":true,"indexes":[]}]}"#,
        )
        .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(1_300)).await;
        let sessions = fireemu_core_types::ids::CollectionId::try_new("sessions").unwrap();
        assert_eq!(
            backend
                .ttl_policy("demo-app", "staging", &sessions)
                .unwrap()
                .field
                .canonical(),
            "expireAt"
        );

        // Removing the declaration removes the policy for a project that never patched.
        std::fs::write(&path, declared("false")).unwrap();
        wait_for_ttl(&backend, "sessions", false).await;
        drop(backend);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn index_reload_replaces_the_query_planners_catalog() {
        let dir = scratch("indexes");
        let path = dir.join("firestore.indexes.json");
        std::fs::write(&path, r#"{"indexes":[],"fieldOverrides":[]}"#).unwrap();
        let gateway = Gateway {
            enforce_limits: true,
            ctx: PlanningContext {
                edition: FirestoreEdition::Standard,
                api_mode: FirestoreApiMode::Native,
                policy: IndexValidationPolicy::Production,
            },
            indexes: IndexSet::default(),
        };
        let backend = Arc::new(LocalBackend::new(
            gateway,
            Arc::new(Mutex::new(VirtualClock::new(LogicalInstant::UNIX_EPOCH))),
            7,
        ));
        start_index_reload_supervisor(
            path.display().to_string(),
            "staging".to_owned(),
            &backend,
            control::IndexFileChecks::Deploy,
            None,
        );
        std::fs::write(
            &path,
            r#"{"indexes":[{"collectionGroup":"items","queryScope":"COLLECTION","fields":[{"fieldPath":"a","order":"ASCENDING"},{"fieldPath":"b","order":"DESCENDING"}]}],"fieldOverrides":[]}"#,
        )
        .unwrap();
        for _ in 0..30 {
            if backend.indexes_for_database("staging").composites().len() == 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(backend.indexes().composites().is_empty());
        assert_eq!(
            backend.indexes_for_database("staging").composites().len(),
            1
        );
        drop(backend);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Only an Enterprise daemon reloads text indexes, for its own project and profile.
    #[test]
    fn only_an_enterprise_daemon_reloads_text_indexes() {
        let mut cfg = RuntimeConfig {
            auth_project: "demo-app".to_owned(),
            production_exact: true,
            ..Default::default()
        };
        assert!(file_text_reload(&cfg).is_none());
        cfg.edition = FirestoreEdition::Enterprise;
        let text = file_text_reload(&cfg).unwrap();
        assert_eq!(text.project, "demo-app");
        assert!(text.production_exact);
    }

    /// Review S10: an Enterprise index reload replaces the file's text indexes in the catalog
    /// search uses, and keeps them when the new generation is refused.
    #[tokio::test]
    async fn index_reload_replaces_the_files_text_indexes() {
        let dir = scratch("text-indexes");
        let path = dir.join("firestore.indexes.json");
        let text_index = |field: &str| {
            format!(
                r#"{{"indexes":[{{"collectionGroup":"items","queryScope":"COLLECTION","fields":[{{"fieldPath":"{field}","searchConfig":{{"textSpec":{{"indexSpecs":[{{"indexType":"TOKENIZED","matchType":"MATCH_GLOBALLY"}}]}}}}}}]}}],"fieldOverrides":[]}}"#
            )
        };
        std::fs::write(&path, text_index("title")).unwrap();
        let gateway = Gateway {
            enforce_limits: true,
            ctx: PlanningContext {
                edition: FirestoreEdition::Enterprise,
                api_mode: FirestoreApiMode::Native,
                policy: IndexValidationPolicy::Production,
            },
            indexes: IndexSet::default(),
        };
        let backend = Arc::new(LocalBackend::new(
            gateway,
            Arc::new(Mutex::new(VirtualClock::new(LogicalInstant::UNIX_EPOCH))),
            7,
        ));
        let mut catalog = fireemu_core_firestore::text_index::TextIndexCatalog::default();
        control::add_file_text_indexes(
            &mut catalog,
            "demo-app",
            "staging",
            &path.display().to_string(),
            &text_index("title"),
            false,
        )
        .unwrap();
        let catalog = Arc::new(Mutex::new(catalog));
        backend
            .set_text_indexes(Arc::clone(&catalog), false)
            .unwrap();
        start_index_reload_supervisor(
            path.display().to_string(),
            "staging".to_owned(),
            &backend,
            control::IndexFileChecks::Deploy,
            Some(FileTextReload {
                project: "demo-app".to_owned(),
                production_exact: false,
            }),
        );
        let field = || {
            catalog
                .lock()
                .unwrap()
                .get("demo-app", "staging", "file-text-0")
                .map(|definition| definition.fields[0].path.canonical())
        };
        assert_eq!(field().as_deref(), Some("title"));
        std::fs::write(&path, text_index("summary")).unwrap();
        for _ in 0..30 {
            if field().as_deref() == Some("summary") {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert_eq!(field().as_deref(), Some("summary"));
        drop(backend);
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod exit_code_tests {
    use super::reportable_exit_code;

    #[test]
    fn codes_that_fit_a_byte_are_reported_unchanged() {
        assert_eq!(reportable_exit_code(0), 0);
        assert_eq!(reportable_exit_code(1), 1);
        assert_eq!(reportable_exit_code(23), 23);
        assert_eq!(reportable_exit_code(255), 255);
    }

    #[test]
    fn signal_terminations_keep_their_unix_spelling() {
        // `exit_code` maps a signal to 128 + signal; SIGKILL is 137, SIGTERM 143, SIGSEGV 139.
        for code in [128 + 9, 128 + 15, 128 + 11] {
            assert_eq!(reportable_exit_code(code), u8::try_from(code).unwrap());
        }
    }

    #[test]
    fn windows_negative_status_codes_never_report_success() {
        // `cmd /c exit -1`, STATUS_ACCESS_VIOLATION, STATUS_CONTROL_C_EXIT, and the extreme.
        for code in [-1, -1_073_741_819, -1_073_741_510, i32::MIN] {
            assert_eq!(
                reportable_exit_code(code),
                1,
                "a negative child status must not be reported as success"
            );
        }
    }

    #[test]
    fn codes_above_a_byte_never_report_success_or_a_truncated_value() {
        // 256 and 512 truncate to 0 under a cast; 300 truncates to 44.
        for code in [256, 300, 512, 0x0100_0000, i32::MAX] {
            assert_eq!(reportable_exit_code(code), 1);
        }
    }
}

#[cfg(test)]
mod reset_pubsub_tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use fireemu_core_pubsub::{PubSubState, TopicName};

    use super::{functions, reset_function_pubsub_resources};

    fn manifest_resources(project: &str) -> Vec<functions::FunctionPubSubResource> {
        let manifest = fireemu_adapter_functions::manifest_json::parse_manifest(
            &serde_json::json!({"functions": [
                {"name": "worker", "trigger": {"type": "pubsub", "topic": "shared-jobs"}}
            ]}),
        )
        .expect("the manifest parses");
        functions::function_pubsub_resources(
            project,
            &manifest,
            fireemu_adapter_functions::events::SubscriptionNaming::default(),
            crate::config::CompatibilityProfile::Emulator,
        )
        .expect("the resources resolve")
    }

    /// RSTPS-2: topics are a daemon-wide budget that any project can fill, so recreating the
    /// Functions resources after a reset can be refused by state this session does not own.
    /// The refusal is reported; it must not panic while the Pub/Sub state lock is held,
    /// because that poisons the lock and every later Pub/Sub request panics on it in turn.
    #[test]
    fn a_refused_reprovision_is_reported_and_leaves_the_lock_usable() {
        let resources = manifest_resources("demo-app");
        let pubsub = Mutex::new(PubSubState::new(11));
        {
            let mut state = pubsub.lock().expect("the fresh lock is usable");
            // Another project fills the daemon-wide topic budget. Wiping `demo-app` frees
            // nothing, so the recreate below has nowhere to go.
            for index in 0..fireemu_core_pubsub::state::MAX_TOPICS {
                let name = TopicName::new("demo-other", format!("filler-{index}"))
                    .expect("the topic name is valid");
                state
                    .create_topic(name, BTreeMap::new())
                    .expect("the budget admits this topic");
            }
        }

        let error = reset_function_pubsub_resources(&pubsub, "demo-app", &resources)
            .expect_err("a reprovision with no room must be refused");

        assert!(error.contains("reprovisioned"), "{error}");
        assert!(error.contains("shared-jobs"), "{error}");
        // The lock is still usable, which a panic through the guard would have prevented.
        let mut state = pubsub
            .lock()
            .expect("the refusal must not poison the Pub/Sub state lock");
        assert!(state.list_topics("demo-app").is_empty());
        state.clear_project("demo-other");
        drop(state);

        // With the budget free, the same reset succeeds and the manifest's resources are back.
        reset_function_pubsub_resources(&pubsub, "demo-app", &resources)
            .expect("the reset succeeds once there is room");
        let state = pubsub.lock().expect("the lock is still usable");
        assert_eq!(state.list_topics("demo-app").len(), 1);
        assert_eq!(state.list_subscriptions("demo-app").len(), 1);
    }
}

#[cfg(test)]
mod loopback_peer_tests {
    use std::net::{SocketAddr, TcpListener, UdpSocket};

    use super::{post_json, refuse_non_loopback_peer};

    /// LOOPPEER-1: the origin rule accepts the name `localhost`, and a name is resolved by the
    /// host, which can be told to resolve it elsewhere. What the connection reached is what
    /// decides whether the control capability is written to it.
    #[test]
    fn only_a_peer_on_the_loopback_interface_is_trusted() {
        for loopback in ["127.0.0.1:4400", "127.0.0.2:4400", "[::1]:4400"] {
            let peer: SocketAddr = loopback.parse().expect("the address parses");
            assert_eq!(refuse_non_loopback_peer(peer), Ok(()), "{loopback}");
        }
        for routable in ["10.0.0.1:4400", "203.0.113.7:80", "[2001:db8::1]:4400"] {
            let peer: SocketAddr = routable.parse().expect("the address parses");
            let refusal =
                refuse_non_loopback_peer(peer).expect_err("a routable peer must be refused");
            assert!(refusal.contains("not loopback"), "{refusal}");
            assert!(refusal.contains(&peer.ip().to_string()), "{refusal}");
        }
    }

    /// The address this host would use to reach the outside world, when it has one. No packet
    /// is sent: a connected UDP socket only fixes the route so the local address can be read.
    fn outward_address() -> Option<std::net::IpAddr> {
        let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
        socket.connect("203.0.113.1:80").ok()?;
        let address = socket.local_addr().ok()?.ip();
        (!address.is_loopback() && !address.is_unspecified()).then_some(address)
    }

    /// LOOPPEER-2: the same rule over a real connection. A Hub reached on this host's own
    /// non-loopback address is refused, and the socket it reached is left with nothing written
    /// to it, so the control capability never lands where other hosts can also connect.
    ///
    /// The refusal is the claim being fixed here. The check that nothing was written is
    /// best-effort by nature: connecting to an ephemeral port on this same host can produce a
    /// TCP simultaneous open, where the socket connects to itself and the listener never sees
    /// it. That case leaves nothing to inspect, and the test says so rather than hanging on an
    /// accept that will not arrive.
    #[test]
    fn a_hub_reached_off_the_loopback_interface_is_never_sent_the_capability() {
        let Some(address) = outward_address() else {
            // A host with no non-loopback address cannot exercise this; LOOPPEER-1 still does.
            return;
        };
        let Ok(listener) = TcpListener::bind((address, 0)) else {
            return;
        };
        let bound = listener.local_addr().expect("the listener has an address");
        listener
            .set_nonblocking(true)
            .expect("the listener accepts without blocking");

        let refusal = post_json(
            &bound.to_string(),
            "/_admin/export",
            "{}",
            "secret-control-token",
        )
        .expect_err("a non-loopback peer must be refused");

        assert!(refusal.contains("not loopback"), "{refusal}");
        assert!(refusal.contains(&address.to_string()), "{refusal}");

        // Whatever reached the listener, if anything did, carried no request.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while std::time::Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    use std::io::Read as _;
                    stream
                        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                        .expect("the timeout is set");
                    let mut received = Vec::new();
                    let _ = stream.read_to_end(&mut received);
                    assert!(
                        received.is_empty(),
                        "nothing may be written to a non-loopback peer, but it received {:?}",
                        String::from_utf8_lossy(&received)
                    );
                    return;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(_) => return,
            }
        }
    }
}

#[cfg(test)]
mod network_exposure_tests {
    use super::{connectable, network_exposure_warnings};
    use std::net::SocketAddr;

    fn addr(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    #[test]
    fn an_unspecified_listener_is_advertised_at_the_loopback_address_of_its_family() {
        assert_eq!(connectable(addr("0.0.0.0:8080")), addr("127.0.0.1:8080"));
        assert_eq!(connectable(addr("[::]:9099")), addr("[::1]:9099"));
        for kept in ["127.0.0.1:1", "[::1]:2", "192.168.1.10:3", "[fe80::1]:4"] {
            assert_eq!(connectable(addr(kept)), addr(kept), "{kept}");
        }
    }

    #[test]
    fn only_listeners_off_loopback_are_warned_about() {
        let warnings = network_exposure_warnings(&[
            ("firestore", Some(addr("0.0.0.0:8080"))),
            ("auth", Some(addr("127.0.0.1:9099"))),
            ("storage", None),
            ("pubsub", Some(addr("[::]:8085"))),
            ("tasks", Some(addr("[::1]:9499"))),
        ]);
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(
            warnings[0].starts_with("firestore listens on 0.0.0.0:8080"),
            "{warnings:?}"
        );
        assert!(
            warnings[1].starts_with("pubsub listens on [::]:8085"),
            "{warnings:?}"
        );
        assert!(warnings[0].contains("control API answers loopback peers only"));
    }
}

#[cfg(test)]
mod storage_endpoint_tests {
    use super::{child_environment, BoundAddrs, RuntimeConfig};
    use crate::config::Selection;
    use fireemu_adapter_http::storage::StorageServerRequests;
    use fireemu_core_app_check::verify::BaselineMode;

    const CAPABILITY: &str = "0123456789abcdef0123456789abcdef";

    fn addrs() -> BoundAddrs {
        let loopback = |port: u16| Some(std::net::SocketAddr::from(([127, 0, 0, 1], port)));
        BoundAddrs {
            firestore: loopback(8080),
            auth: loopback(9099),
            storage: loopback(9199),
            functions: None,
            hosting: None,
            hosting_sites: Vec::new(),
            eventarc: None,
            tasks: None,
            pubsub: None,
            database: None,
            hub: None,
            ui: None,
            logging: None,
            control: std::net::SocketAddr::from(([127, 0, 0, 1], 9099)),
        }
    }

    fn storage_endpoint(cfg: &RuntimeConfig, only: &Selection) -> Option<String> {
        child_environment(cfg, only, &addrs(), "control-token", CAPABILITY)
            .into_iter()
            .find(|(name, _)| name == "STORAGE_EMULATOR_HOST")
            .map(|(_, value)| value)
    }

    fn config_with_storage(mode: BaselineMode) -> RuntimeConfig {
        let mut cfg = RuntimeConfig::default();
        cfg.app_check.enabled = true;
        cfg.app_check.storage = mode;
        cfg
    }

    fn capability_config(mode: BaselineMode) -> RuntimeConfig {
        let mut cfg = config_with_storage(mode);
        cfg.app_check.storage_server_requests = StorageServerRequests::Capability;
        cfg
    }

    /// `@google-cloud/storage` 8.1 and later refuse a URL with embedded credentials, so the
    /// Admin Storage endpoint is the plain `http://host:port` unless Storage App Check
    /// enforcement is the reason to carry the capability.
    #[test]
    fn the_admin_storage_endpoint_is_plain_unless_storage_app_check_is_enforced() {
        let plain = Some("http://127.0.0.1:9199".to_owned());
        let all = Selection::default();
        assert_eq!(storage_endpoint(&RuntimeConfig::default(), &all), plain);
        assert_eq!(
            storage_endpoint(&config_with_storage(BaselineMode::Off), &all),
            plain
        );
        assert_eq!(
            storage_endpoint(&config_with_storage(BaselineMode::Unenforced), &all),
            plain
        );
    }

    /// The default, `loopback`, needs no capability: the Storage adapter admits the server-side
    /// request by its shape, so the Admin SDK (any version) gets the plain endpoint even while
    /// Storage App Check is `enforced`.
    #[test]
    fn enforced_storage_app_check_exports_the_plain_endpoint_by_default() {
        let all = Selection::default();
        assert_eq!(
            RuntimeConfig::default().app_check.storage_server_requests,
            StorageServerRequests::Loopback
        );
        assert_eq!(
            storage_endpoint(&config_with_storage(BaselineMode::Enforced), &all),
            Some("http://127.0.0.1:9199".to_owned())
        );
    }

    #[test]
    fn capability_mode_keeps_the_admin_capability_in_the_endpoint_only_while_enforced() {
        let all = Selection::default();
        assert_eq!(
            storage_endpoint(&capability_config(BaselineMode::Enforced), &all),
            Some(format!("http://fireemu:{CAPABILITY}@127.0.0.1:9199"))
        );
        for mode in [BaselineMode::Off, BaselineMode::Unenforced] {
            assert_eq!(
                storage_endpoint(&capability_config(mode), &all),
                Some("http://127.0.0.1:9199".to_owned()),
                "{mode:?}"
            );
        }
    }

    fn any_mode() -> impl proptest::strategy::Strategy<Value = BaselineMode> {
        proptest::prop_oneof![
            proptest::strategy::Just(BaselineMode::Off),
            proptest::strategy::Just(BaselineMode::Unenforced),
            proptest::strategy::Just(BaselineMode::Enforced),
        ]
    }

    proptest::proptest! {
        /// Whatever the three products are set to, and whichever services `--only` leaves
        /// selected, the endpoint carries the capability exactly when the effective Storage
        /// mode is `enforced` and `storageServerRequests` is `capability`; it is always
        /// `http://host:port` otherwise, and never leaks the capability into the
        /// browser-facing `FIREBASE_STORAGE_EMULATOR_HOST`.
        #[test]
        fn the_capability_is_present_exactly_when_the_effective_storage_mode_is_enforced(
            auth in any_mode(),
            firestore in any_mode(),
            storage in any_mode(),
            capability_mode in proptest::bool::ANY,
            appcheck_selected in proptest::bool::ANY,
            functions_selected in proptest::bool::ANY,
        ) {
            let mut cfg = RuntimeConfig::default();
            cfg.app_check.enabled = true;
            cfg.app_check.auth = auth;
            cfg.app_check.firestore = firestore;
            cfg.app_check.storage = storage;
            if capability_mode {
                cfg.app_check.storage_server_requests = StorageServerRequests::Capability;
            }
            let only = Selection {
                appcheck: appcheck_selected,
                functions: functions_selected,
                ..Selection::default()
            };
            let env = child_environment(&cfg, &only, &addrs(), "control-token", CAPABILITY);
            let value = |name: &str| {
                env.iter().find(|(n, _)| n == name).map(|(_, v)| v.clone())
            };
            let endpoint = value("STORAGE_EMULATOR_HOST").expect("storage is selected");
            if storage == BaselineMode::Enforced && capability_mode {
                // `enforces_selected` keeps the verifier whatever `--only` names.
                proptest::prop_assert_eq!(
                    endpoint,
                    format!("http://fireemu:{CAPABILITY}@127.0.0.1:9199")
                );
            } else {
                proptest::prop_assert_eq!(endpoint, "http://127.0.0.1:9199".to_owned());
            }
            proptest::prop_assert_eq!(
                value("FIREBASE_STORAGE_EMULATOR_HOST"),
                Some("127.0.0.1:9199".to_owned())
            );
            proptest::prop_assert!(env.iter().all(|(n, v)| n == "STORAGE_EMULATOR_HOST"
                || !v.contains(CAPABILITY)));
        }
    }

    /// The capability follows the policy the Storage adapter actually holds: another product's
    /// enforcement never adds it.
    #[test]
    fn only_the_effective_storage_mode_decides_the_capability() {
        let all = Selection::default();
        let mut firestore_only = RuntimeConfig::default();
        firestore_only.app_check.enabled = true;
        firestore_only.app_check.firestore = BaselineMode::Enforced;
        firestore_only.app_check.auth = BaselineMode::Enforced;
        assert_eq!(
            storage_endpoint(&firestore_only, &all).as_deref(),
            Some("http://127.0.0.1:9199")
        );
    }
}

#[cfg(test)]
mod ephemeral_bind_tests {
    use super::*;
    use std::cell::RefCell;

    thread_local! {
        static OFFERED: RefCell<Vec<std::net::TcpListener>> = const { RefCell::new(Vec::new()) };
    }

    /// Offers the queued listeners first (last one first), then whatever the kernel picks.
    fn scripted_pick(addr: &str) -> std::io::Result<std::net::TcpListener> {
        match OFFERED.with(|q| q.borrow_mut().pop()) {
            Some(listener) => Ok(listener),
            None => std::net::TcpListener::bind(addr),
        }
    }

    fn offer(listeners: Vec<std::net::TcpListener>) {
        OFFERED.with(|q| *q.borrow_mut() = listeners);
    }

    fn port_of(listener: &std::net::TcpListener) -> u16 {
        listener.local_addr().unwrap().port()
    }

    // The failure seen on Linux CI: the kernel hands the control listener the port a test
    // had configured for the Auth emulator it left out of --only.
    #[tokio::test]
    async fn an_ephemeral_bind_never_takes_a_configured_port() {
        let configured = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let usable = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let (configured_port, usable_port) = (port_of(&configured), port_of(&usable));
        offer(vec![usable, configured]);
        let bound =
            bind_ephemeral_avoiding("127.0.0.1:0", &[configured_port], scripted_pick).unwrap();
        assert_eq!(bound.local_addr().unwrap().port(), usable_port);
    }

    thread_local! {
        static REJECTED_PORT: std::cell::Cell<u16> = const { std::cell::Cell::new(0) };
        static STILL_HELD: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
    }

    /// The first offer is the avoided port; at the second, the avoided port must still be
    /// taken, or the kernel could offer it again.
    fn checking_pick(addr: &str) -> std::io::Result<std::net::TcpListener> {
        if let Some(listener) = OFFERED.with(|q| q.borrow_mut().pop()) {
            return Ok(listener);
        }
        let port = REJECTED_PORT.with(std::cell::Cell::get);
        STILL_HELD.with(|held| {
            held.set(Some(
                std::net::TcpListener::bind(format!("127.0.0.1:{port}")).is_err(),
            ));
        });
        std::net::TcpListener::bind(addr)
    }

    #[tokio::test]
    async fn a_rejected_port_stays_held_until_a_usable_one_is_found() {
        let configured = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = port_of(&configured);
        REJECTED_PORT.with(|cell| cell.set(port));
        offer(vec![configured]);
        bind_ephemeral_avoiding("127.0.0.1:0", &[port], checking_pick).unwrap();
        assert_eq!(STILL_HELD.with(std::cell::Cell::get), Some(true));
    }

    #[tokio::test]
    async fn an_ephemeral_bind_with_nothing_to_avoid_takes_the_first_offer() {
        let first = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let first_port = port_of(&first);
        offer(vec![first]);
        let bound = bind_ephemeral_avoiding("127.0.0.1:0", &[], scripted_pick).unwrap();
        assert_eq!(bound.local_addr().unwrap().port(), first_port);
    }

    fn same_port(_addr: &str) -> std::io::Result<std::net::TcpListener> {
        OFFERED
            .with(|q| q.borrow().last().map(std::net::TcpListener::try_clone))
            .unwrap()
    }

    // Every attempt is offered a clone of the same configured socket.
    #[tokio::test]
    async fn an_ephemeral_bind_gives_up_when_every_offer_is_configured() {
        let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = port_of(&held);
        offer(vec![held]);
        let error = bind_ephemeral_avoiding("127.0.0.1:0", &[port], same_port)
            .err()
            .unwrap();
        assert!(error.contains("configured"), "{error}");
    }

    fn no_hub_no_logging() -> RuntimeConfig {
        RuntimeConfig {
            logging_enabled: false,
            hub_addr: "127.0.0.1:0".to_owned(),
            hub_addr_explicit: true,
            hub_auto_port: false,
            ..RuntimeConfig::default()
        }
    }

    // Wiring: the control listener of a run without Auth avoids the Auth port the
    // configuration names, which the run leaves alone.
    #[tokio::test]
    async fn the_control_listener_avoids_the_unselected_auth_port() {
        let auth = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut cfg = no_hub_no_logging();
        cfg.http_addr = format!("127.0.0.1:{}", port_of(&auth));
        cfg.firestore_addr = "127.0.0.1:0".to_owned();
        offer(vec![auth.try_clone().unwrap()]);
        let only = Selection::parse("firestore").unwrap();
        let listeners = bind_listeners_with(&cfg, &only, scripted_pick)
            .await
            .unwrap();
        assert_ne!(
            listeners.control.local_addr().unwrap().port(),
            port_of(&auth)
        );
    }

    // Wiring: the automatic Hub avoids the port of a product the run leaves out.
    #[tokio::test]
    async fn the_automatic_hub_avoids_an_unselected_products_port() {
        let firestore = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut cfg = no_hub_no_logging();
        cfg.hub_auto_port = true;
        cfg.http_addr = "127.0.0.1:0".to_owned();
        cfg.firestore_addr = format!("127.0.0.1:{}", port_of(&firestore));
        offer(vec![firestore.try_clone().unwrap()]);
        let only = Selection::parse("auth").unwrap();
        let listeners = bind_listeners_with(&cfg, &only, scripted_pick)
            .await
            .unwrap();
        assert_ne!(
            listeners.hub.unwrap().local_addr().unwrap().port(),
            port_of(&firestore)
        );
    }

    #[test]
    fn the_configured_ports_are_every_nonzero_address_port() {
        let at = |port: u16| format!("127.0.0.1:{port}");
        let cfg = RuntimeConfig {
            firestore_addr: at(1),
            http_addr: at(2),
            storage_addr: at(3),
            functions_addr: at(4),
            hosting_addr: at(5),
            eventarc_addr: at(6),
            tasks_addr: at(7),
            pubsub_addr: at(8),
            database_addr: at(9),
            hub_addr: at(10),
            ui_addr: at(11),
            logging_addr: at(0),
            ..RuntimeConfig::default()
        };
        assert_eq!(configured_ports(&cfg), (1..=11).collect::<Vec<u16>>());
        let bracketed = RuntimeConfig {
            http_addr: "[::1]:12".to_owned(),
            ..cfg
        };
        // 12 is named by no other address, so only the bracketed host can supply it.
        let mut expected: Vec<u16> = (1..=11).collect();
        expected[1] = 12;
        assert_eq!(configured_ports(&bracketed), expected);
    }

    #[test]
    fn configured_ports_excluding_keeps_duplicate_port_of_other_service() {
        let mut cfg = no_hub_no_logging();
        cfg.eventarc_addr = "127.0.0.1:9299".to_owned();
        cfg.pubsub_addr = "127.0.0.1:9299".to_owned();
        let avoid = super::configured_ports_excluding(&cfg, Some(super::ConfiguredPort::Eventarc));
        assert!(
            avoid.contains(&9299),
            "another service's port 9299 must remain avoided even when it matches Eventarc's own default"
        );
    }

    static PORT_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// Finds a base port `p` where `p`, `p + 1`, and `p + 2` are currently bindable on `host`.
    fn free_port_triple(host: &str) -> u16 {
        for _ in 0..64 {
            let probe = std::net::TcpListener::bind(format!("{host}:0")).unwrap();
            let base = probe.local_addr().unwrap().port();
            drop(probe);
            if base > u16::MAX - 3 {
                continue;
            }
            if let (Ok(a), Ok(b), Ok(c)) = (
                std::net::TcpListener::bind(format!("{host}:{base}")),
                std::net::TcpListener::bind(format!("{host}:{}", base + 1)),
                std::net::TcpListener::bind(format!("{host}:{}", base + 2)),
            ) {
                drop((a, b, c));
                return base;
            }
        }
        panic!("could not find three consecutive free ports on {host}");
    }

    #[tokio::test]
    async fn relocatable_eventarc_skips_configured_pubsub_port_and_both_bind() {
        let _guard = PORT_TEST_LOCK.lock().await;
        let base = free_port_triple("127.0.0.1");
        let blocker = std::net::TcpListener::bind(format!("127.0.0.1:{base}")).unwrap();
        let mut cfg = no_hub_no_logging();
        cfg.firestore_addr = "127.0.0.1:0".to_owned();
        cfg.http_addr = "127.0.0.1:0".to_owned();
        cfg.storage_addr = "127.0.0.1:0".to_owned();
        cfg.functions_addr = "127.0.0.1:0".to_owned();
        cfg.functions_source = Some("functions".to_owned());
        cfg.tasks_addr = "127.0.0.1:0".to_owned();
        cfg.eventarc_addr = format!("127.0.0.1:{base}");
        cfg.eventarc_addr_explicit = false;
        cfg.eventarc_enabled = true;
        cfg.pubsub_addr = format!("127.0.0.1:{}", base + 1);
        cfg.pubsub_enabled = true;
        let only = Selection::parse("functions,pubsub").unwrap();
        let listeners = bind_listeners(&cfg, &only).await.unwrap();
        drop(blocker);
        let eventarc_port = listeners.eventarc.unwrap().local_addr().unwrap().port();
        let pubsub_port = listeners.pubsub.unwrap().local_addr().unwrap().port();
        assert_eq!(pubsub_port, base + 1);
        assert_ne!(eventarc_port, base);
        assert_ne!(eventarc_port, base + 1);
        assert!(eventarc_port >= base + 2);
    }

    #[tokio::test]
    async fn relocatable_tasks_and_hosting_primary_skip_configured_ports() {
        let _guard = PORT_TEST_LOCK.lock().await;
        // Cloud Tasks skips Pub/Sub's configured port when its default port is busy.
        let base = free_port_triple("127.0.0.1");
        let blocker = std::net::TcpListener::bind(format!("127.0.0.1:{base}")).unwrap();
        let mut cfg = no_hub_no_logging();
        cfg.functions_addr = "127.0.0.1:0".to_owned();
        cfg.functions_source = Some("functions".to_owned());
        cfg.eventarc_addr = "127.0.0.1:0".to_owned();
        cfg.tasks_addr = format!("127.0.0.1:{base}");
        cfg.tasks_addr_explicit = false;
        cfg.tasks_enabled = true;
        cfg.pubsub_addr = format!("127.0.0.1:{}", base + 1);
        cfg.pubsub_enabled = true;
        let only = Selection::parse("functions,pubsub").unwrap();
        let listeners = bind_listeners(&cfg, &only).await.unwrap();
        drop(blocker);
        let tasks_port = listeners.tasks.unwrap().local_addr().unwrap().port();
        let pubsub_port = listeners.pubsub.unwrap().local_addr().unwrap().port();
        assert_eq!(pubsub_port, base + 1);
        assert!(tasks_port >= base + 2);

        // Hosting primary skips Pub/Sub's configured port when its default port is busy.
        let base_h = free_port_triple("127.0.0.1");
        let blocker_h = std::net::TcpListener::bind(format!("127.0.0.1:{base_h}")).unwrap();
        let mut cfg_h = no_hub_no_logging();
        cfg_h.hosting_addr = format!("127.0.0.1:{base_h}");
        cfg_h.hosting_addr_explicit = false;
        cfg_h.hosting = Some(vec![crate::hosting::Config::parse(
            &serde_json::json!({"public": "public"}),
            std::path::Path::new("."),
        )
        .unwrap()]);
        cfg_h.pubsub_addr = format!("127.0.0.1:{}", base_h + 1);
        cfg_h.pubsub_enabled = true;
        let only_h = Selection::parse("hosting,pubsub").unwrap();
        let listeners_h = bind_listeners(&cfg_h, &only_h).await.unwrap();
        drop(blocker_h);
        let hosting_port = listeners_h.hosting[0].local_addr().unwrap().port();
        let pubsub_port = listeners_h.pubsub.unwrap().local_addr().unwrap().port();
        assert_eq!(pubsub_port, base_h + 1);
        assert!(hosting_port >= base_h + 2);
    }

    #[tokio::test]
    async fn relocatable_service_yields_when_other_service_configures_its_default_port() {
        let _guard = PORT_TEST_LOCK.lock().await;
        let base = free_port_triple("127.0.0.1");
        let mut cfg = no_hub_no_logging();
        cfg.functions_addr = "127.0.0.1:0".to_owned();
        cfg.functions_source = Some("functions".to_owned());
        cfg.tasks_addr = "127.0.0.1:0".to_owned();
        cfg.eventarc_addr = format!("127.0.0.1:{base}");
        cfg.eventarc_addr_explicit = false;
        cfg.eventarc_enabled = true;
        cfg.pubsub_addr = format!("127.0.0.1:{base}");
        cfg.pubsub_enabled = true;
        let only = Selection::parse("functions,pubsub").unwrap();
        let listeners = bind_listeners(&cfg, &only).await.unwrap();
        let eventarc_port = listeners.eventarc.unwrap().local_addr().unwrap().port();
        let pubsub_port = listeners.pubsub.unwrap().local_addr().unwrap().port();
        assert_eq!(pubsub_port, base);
        assert_ne!(eventarc_port, base);
    }

    #[tokio::test]
    async fn ui_bind_honours_ipv6_host_and_auto_port_avoids_configured_ports() {
        // Explicit IPv6 loopback UI address binds on ::1, not 127.0.0.1.
        let Ok(probe) = std::net::TcpListener::bind("[::1]:0") else {
            return; // Skip IPv6-only assertions if IPv6 loopback is unavailable.
        };
        let free_v6_port = probe.local_addr().unwrap().port();
        drop(probe);

        let mut cfg = no_hub_no_logging();
        cfg.ui_addr = format!("[::1]:{free_v6_port}");
        cfg.ui_enabled = true;
        cfg.ui_addr_explicit = true;
        cfg.ui_auto_port = false;
        let crate::ui::Ui::Bound(bound) = crate::ui::bind(&cfg, &[]).await.unwrap() else {
            panic!("expected UI to bind on [::1]");
        };
        let local = bound.local_addr().unwrap();
        assert_eq!(
            local.ip(),
            std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
        );
        assert_eq!(local.port(), free_v6_port);
        drop(bound);

        // Auto port on IPv6 loopback binds on ::1, rejects the avoided offer, and adopts the next offered listener.
        let avoided_listener = std::net::TcpListener::bind("[::1]:0").unwrap();
        let avoided_port = avoided_listener.local_addr().unwrap().port();
        let accepted_listener = std::net::TcpListener::bind("[::1]:0").unwrap();
        let accepted_port = accepted_listener.local_addr().unwrap().port();
        offer(vec![
            avoided_listener.try_clone().unwrap(),
            accepted_listener.try_clone().unwrap(),
        ]);
        let mut auto_cfg = no_hub_no_logging();
        auto_cfg.ui_addr = "[::1]:0".to_owned();
        auto_cfg.ui_enabled = true;
        auto_cfg.ui_addr_explicit = true;
        auto_cfg.ui_auto_port = true;
        let crate::ui::Ui::Bound(auto_bound) =
            crate::ui::bind_with(&auto_cfg, &[avoided_port], scripted_pick)
                .await
                .unwrap()
        else {
            panic!("expected auto UI to bind on [::1]:0");
        };
        let auto_local = auto_bound.local_addr().unwrap();
        assert_eq!(
            auto_local.ip(),
            std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
        );
        assert_eq!(auto_local.port(), accepted_port);
        assert_ne!(auto_local.port(), avoided_port);
        drop((auto_bound, avoided_listener, accepted_listener));
    }

    #[tokio::test]
    async fn ui_bind_loopback_filter_disabled_and_busy_modes_work_without_ipv6() {
        // Loopback resolver guard drops non-loopback addresses and refuses all-non-loopback results.
        let mixed = crate::ui::filter_loopback_addrs(
            "localhost:4000",
            [
                "192.0.2.10:4000".parse().unwrap(),
                "[::1]:4000".parse().unwrap(),
            ],
        )
        .unwrap();
        assert_eq!(mixed, vec!["[::1]:4000".parse().unwrap()]);
        assert!(crate::ui::filter_loopback_addrs(
            "localhost:4000",
            ["192.0.2.10:4000".parse().unwrap()],
        )
        .is_err());

        // Disabled UI does not bind.
        let mut disabled_cfg = no_hub_no_logging();
        disabled_cfg.ui_enabled = false;
        assert!(matches!(
            crate::ui::bind(&disabled_cfg, &[]).await.unwrap(),
            crate::ui::Ui::Disabled
        ));

        // Busy default UI returns Unavailable, while busy explicit UI returns Err.
        let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let busy_port = busy.local_addr().unwrap().port();
        let mut best_effort = no_hub_no_logging();
        best_effort.ui_addr = format!("127.0.0.1:{busy_port}");
        best_effort.ui_enabled = true;
        best_effort.ui_addr_explicit = false;
        assert!(matches!(
            crate::ui::bind(&best_effort, &[]).await.unwrap(),
            crate::ui::Ui::Unavailable(_)
        ));
        let mut explicit_busy = best_effort;
        explicit_busy.ui_addr_explicit = true;
        assert!(crate::ui::bind(&explicit_busy, &[]).await.is_err());
        drop(busy);
    }

    #[test]
    fn daemon_ui_port_rejects_out_of_range_and_non_integer_values() {
        for (raw, expected) in [
            ("0", Ok(("127.0.0.1:0", false))),
            ("65535", Ok(("127.0.0.1:65535", true))),
            ("65536", Err(())),
            ("-1", Err(())),
            ("4000.5", Err(())),
            ("\"4000\"", Err(())),
        ] {
            let value: serde_json::Value = serde_json::from_str(&format!(
                "{{\"schemaVersion\":1,\"daemon\":{{\"uiPort\":{raw}}}}}"
            ))
            .unwrap();
            let result = RuntimeConfig::from_json(&value);
            if let Ok((addr, enabled)) = expected {
                let cfg = result.unwrap_or_else(|e| panic!("raw={raw}: {e}"));
                assert_eq!(cfg.ui_addr, addr, "raw={raw}");
                assert_eq!(cfg.ui_enabled, enabled, "raw={raw}");
            } else {
                let err = result.unwrap_err().to_string();
                assert!(err.contains("daemon.uiPort"), "raw={raw}: {err}");
            }
        }
    }
}

#[cfg(test)]
#[path = "main_hosting_multisite_tests.rs"]
mod hosting_bind_tests;

#[cfg(test)]
mod stop_signal_tests {
    use super::{StopCounter, StopSignal, StopStep, STOP_REPEAT_WINDOW};

    /// The acknowledgement file is honoured only for the launcher that is this process's
    /// parent: the variables are inherited by daemons started below another daemon's command.
    #[test]
    fn the_stop_acknowledgement_belongs_to_the_parent_launcher() {
        use super::stop_acknowledgement_for as file;
        let path = |name: &str| Some(std::ffi::OsString::from(name));
        assert_eq!(
            file(Some("41"), path("/tmp/x/acknowledged"), Some(41)),
            Some(std::path::PathBuf::from("/tmp/x/acknowledged"))
        );
        for (launcher, named, parent) in [
            (Some("41"), path("/tmp/x/acknowledged"), Some(42)),
            (Some("41"), path("/tmp/x/acknowledged"), None),
            (None, path("/tmp/x/acknowledged"), Some(41)),
            (Some("41"), None, Some(41)),
            (Some("41"), path(""), Some(41)),
            (Some(""), path("/tmp/x/acknowledged"), Some(41)),
            (Some("41 "), path("/tmp/x/acknowledged"), Some(41)),
            (Some("launcher"), path("/tmp/x/acknowledged"), Some(41)),
        ] {
            assert_eq!(
                file(launcher, named.clone(), parent),
                None,
                "{launcher:?} {named:?} {parent:?}"
            );
        }
    }
    use proptest::prelude::*;
    use std::time::{Duration, Instant};

    #[test]
    fn every_stop_signal_has_its_posix_name_number_and_command_signal() {
        let table = StopSignal::ALL.map(|signal| {
            (
                signal.name(),
                signal.number(),
                signal.child_signal(),
                signal.announcement(),
            )
        });
        assert_eq!(
            table,
            [
                (
                    "SIGINT",
                    2,
                    "-INT",
                    "shutting down (press Ctrl-C again to stop at once)".to_owned()
                ),
                ("SIGTERM", 15, "-TERM", "shutting down (SIGTERM)".to_owned()),
                ("SIGHUP", 1, "-TERM", "shutting down (SIGHUP)".to_owned()),
                ("SIGQUIT", 3, "-TERM", "shutting down (SIGQUIT)".to_owned()),
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_numbers_are_the_platform_signal_numbers() {
        use tokio::signal::unix::SignalKind;
        for signal in StopSignal::ALL {
            assert_eq!(signal.kind().as_raw_value(), signal.number(), "{signal:?}");
        }
        assert_eq!(StopSignal::Hangup.kind(), SignalKind::hangup());
        assert_eq!(StopSignal::Quit.kind(), SignalKind::quit());
    }

    #[test]
    fn the_first_begins_a_repeat_inside_the_window_is_a_duplicate_and_a_later_one_forces() {
        let start = Instant::now();
        let mut counter = StopCounter::default();
        assert_eq!(counter.observe(start), StopStep::Begin);
        assert_eq!(counter.observe(start), StopStep::Duplicate);
        let edge = STOP_REPEAT_WINDOW
            .checked_sub(Duration::from_millis(1))
            .unwrap();
        assert_eq!(counter.observe(start + edge), StopStep::Duplicate);
        assert_eq!(counter.observe(start + STOP_REPEAT_WINDOW), StopStep::Force);
        // a clock reading before the first (another thread's earlier `Instant`) is a duplicate
        let mut late = StopCounter::default();
        assert_eq!(late.observe(start + edge), StopStep::Begin);
        assert_eq!(late.observe(start), StopStep::Duplicate);
    }

    struct Full(Vec<u8>);

    impl std::io::Write for Full {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.extend_from_slice(buf);
            Err(std::io::Error::from(std::io::ErrorKind::StorageFull))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    // A stop-signal line that cannot be written (stderr on a full disk, a hung-up terminal)
    // must not panic the watcher: the forced exit and the shutdown request depend on it.
    #[test]
    fn a_stop_line_that_cannot_be_written_is_dropped_without_a_panic() {
        let mut full = Full(Vec::new());
        super::diagnostic(&mut full, "SIGINT received again");
        assert_eq!(full.0, b"SIGINT received again");
        let mut written = Vec::new();
        super::diagnostic(&mut written, "shutting down (SIGHUP)");
        assert_eq!(written, b"shutting down (SIGHUP)\n");
    }

    proptest! {
        // Over any arrival pattern the counter is the reference rule: the first signal begins,
        // a signal earlier than the window after the first is a duplicate, any other forces.
        // So a shutdown is forced only by a second signal at least the window after the first.
        #[test]
        fn the_counter_matches_the_reference_rule(
            gaps in prop::collection::vec(0_u64..1_500, 1..8),
        ) {
            let start = Instant::now();
            let mut counter = StopCounter::default();
            let mut at = start;
            let mut first = None;
            for gap in gaps {
                at += Duration::from_millis(gap);
                let expected = match first {
                    None => {
                        first = Some(at);
                        StopStep::Begin
                    }
                    Some(first) if at.duration_since(first) < STOP_REPEAT_WINDOW => {
                        StopStep::Duplicate
                    }
                    Some(_) => StopStep::Force,
                };
                prop_assert_eq!(counter.observe(at), expected);
            }
        }
    }
}
