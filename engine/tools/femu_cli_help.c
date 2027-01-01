#include "femu_cli_help.h"
#include "femu_cli_help_policy.h"
#include "femu_bytes_decide.h"
#include "femu_diagnostic.h"
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

/* Rendered pages and required option values from fireemu 0.79.3 help.rs. */
#ifndef FEMU_NO_ZLIB
#include <zlib.h>
#include "femu_cli_help_data.h"
typedef size_t help_page_t;
#else
typedef const char *help_page_t;
/* Run python3 engine/scripts/gen-cli-help.py after editing the pages. */
/* Begin help pages */
static const char overall[] =
  "fireemu - a local Firebase emulator\n"
  "\n"
  "usage:\n"
  "  fireemu <command> [options]\n"
  "  fireemu --help | -h | help\n"
  "  fireemu help <command>\n"
  "  fireemu <command> --help\n"
  "  fireemu --version\n"
  "\n"
  "commands:\n"
  "  init              create fireemu.toml in the current directory\n"
  "  up                start the emulators and keep them running until Ctrl-C (alias: emulators:start)\n"
  "  exec              start the emulators, run a command, stop them (alias: emulators:exec)\n"
  "  env               print the emulator environment variables of a running suite\n"
  "  clock             inspect or control the virtual clock of a running suite\n"
  "  ctl               send an authenticated request to a running suite's Control API\n"
  "  emulators:export  export the state of a running suite to a directory\n"
  "  doctor            check the installation: binary, UI, Functions runner, Node.js\n"
  "  capabilities      print the capability manifest of the resolved profile as JSON\n"
  "  config            show every configuration key with its value and source, lint for keys with no effect, or print the configuration schema\n"
  "\n"
  "Run `fireemu help <command>` or `fireemu <command> --help` for the options of a command. `--version` prints the version.\n";

static const char init_page[] =
  "fireemu init - create fireemu.toml in the current directory\n"
  "\n"
  "usage:\n"
  "  fireemu init [options]\n"
  "\n"
  "Creates fireemu.toml in the current directory and prints the command to start with it. It never overwrites an existing file unless --force is given. An existing fireemu.json must be removed before creating fireemu.toml.\n"
  "\n"
  "options:\n"
  "  --reference\n"
  "        Also write fireemu.reference.toml, which fireemu does not load. With an existing fireemu.toml or fireemu.json and no --profile or --firebase-json, write only the reference. Copying a key into fireemu.toml makes it explicit and stops productionExact from switching it.\n"
  "  --profile strict|emulator\n"
  "        Compatibility profile. strict follows production Firebase and is recommended, including when migrating from the official emulator; emulator is only for checking alignment with the pinned official emulator and is not needed when migrating. Default: strict (asked interactively).\n"
  "  --firebase-json <file>\n"
  "        Reference this firebase.json from fireemu.toml, so rules, indexes, Functions and ports are read from it on every start. Default: ./firebase.json when it exists (asked interactively).\n"
  "  --interactive\n"
  "        Ask for the missing choices. Default: only when stdin and stdout are terminals.\n"
  "  --yes, --no-interactive\n"
  "        Never ask; use the defaults for what is not given.\n"
  "  --from-project <project-id> [--quota-project <project-id>]\n"
  "        Suggest TOML on stdout using read-only HTTPS GETs. Quota defaults to GOOGLE_CLOUD_QUOTA_PROJECT or the source project. Use FIREEMU_GCP_ACCESS_TOKEN, gcloud auth application-default login (or GOOGLE_APPLICATION_CREDENTIALS), or gcloud auth login.\n"
  "  --from-bundle <path>\n"
  "        Suggest TOML on stdout from a local JSON bundle without authentication or network access.\n"
  "  --write | --output <path>\n"
  "        Save the suggestion to fireemu.toml or a chosen path instead. Partial failures prevent replacement even with --force. Review skipped settings and supply secrets locally.\n"
  "  --force\n"
  "        Replace existing output files. Default: an existing file is an error.\n"
  "  -h, --help\n"
  "        Print this help and exit.\n"
  "\n"
  "See also: fireemu --help\n";

static const char up_page[] =
  "fireemu up - start the emulators and keep them running until Ctrl-C (alias: emulators:start)\n"
  "\n"
  "usage:\n"
  "  fireemu up [options]\n"
  "  fireemu up --plan [--json] [options]\n"
  "  fireemu emulators:start [options]\n"
  "\n"
  "Serves the selected emulators (Firestore, Auth, Storage and App Check; Functions when a codebase is configured, and with it Eventarc and Cloud Tasks; Pub/Sub when configured; the Realtime Database when configured) plus the control API, the Emulator Hub and the UI on loopback until Ctrl-C.\n"
  "\n"
  "options:\n"
  "  --config <file>\n"
  "        Configuration file: TOML (.toml) or JSON (any other extension), with schemaVersion 1. For firebase.json use --firebase-json. Default: ./fireemu.toml or ./fireemu.json when neither --config nor --firebase-json is given (both present is an error; remove one), else the nearest firebase.json (see --no-config-discovery), else the built-in defaults.\n"
  "  --firebase-json <file>\n"
  "        Read ports, rules, indexes and Functions codebases from this firebase.json. Takes precedence over one referenced by --config. Default: the one ./fireemu.toml or ./fireemu.json names, else, without either, the nearest firebase.json in the current directory or a parent.\n"
  "  --profile strict|emulator\n"
  "        Override the configuration profile (default: strict). Also accepts --profile=<value>.\n"
  "  --no-config-discovery\n"
  "        Do not search for ./fireemu.toml, ./fireemu.json or the nearest firebase.json when neither --config nor --firebase-json is given; use the built-in defaults. Also silences the warning for a discovered file that was skipped because of its owner or permissions. Default: the search is on.\n"
  "  -P, --project <id|alias>\n"
  "        Project ID, or an alias from the .firebaserc next to the firebase.json (else the current directory). Default: the .firebaserc default, else daemon.authProject from --config, else demo-app.\n"
  "  --only <list>\n"
  "        Comma-separated services to start: auth, firestore, storage, functions (or functions:<codebase>), eventarc, tasks, pubsub, database, appcheck, hosting. Default: Firestore, Auth, Storage and App Check; Functions when a codebase is configured (firebase.json or --functions), and with it Eventarc and Cloud Tasks; Pub/Sub when configured (emulators.pubsub, daemon.pubsubPort or --pubsub-port); the Realtime Database when configured (emulators.database, daemon.databasePort or --database-port); Hosting when firebase.json has hosting.public.\n"
  "  --firestore-port <n>\n"
  "        Firestore port. Default: 8080 (0 picks a free port).\n"
  "  --http-port, --auth-port <n>\n"
  "        Auth (Identity Toolkit) port. Default: 9099 (0 picks a free port).\n"
  "  --storage-port <n>\n"
  "        Storage port. Default: 9199 (0 picks a free port).\n"
  "  --functions-port <n>\n"
  "        Functions port, used when a codebase is loaded. Default: 5001 (0 picks a free port).\n"
  "  --hosting-port <n>\n"
  "        Hosting port, used when firebase.json has hosting.public. Default: 5000 (0 picks a free port).\n"
  "  --eventarc-port <n>\n"
  "        Eventarc port. Eventarc starts exactly when a Functions backend is loaded; this option only sets the port. Default: 9299 (0 picks a free port).\n"
  "  --tasks-port <n>\n"
  "        Cloud Tasks port. Cloud Tasks starts exactly when a Functions backend is loaded; this option only sets the port. Default: 9499 (0 picks a free port).\n"
  "  --pubsub-port <n>\n"
  "        Pub/Sub port. Without --only, giving it also starts Pub/Sub; with --only, Pub/Sub starts only when the list names pubsub. Default: 8085 (0 picks a free port).\n"
  "  --database-port <n>\n"
  "        Realtime Database port. Without --only, giving it also starts the Realtime Database; with --only, it starts only when the list names database. Default: 9000 (0 picks a free port).\n"
  "  --functions <dir>\n"
  "        Load exactly one Functions codebase from this directory, whatever firebase.json declares. Default: the codebases firebase.json declares.\n"
  "  --ui-port <n|auto>\n"
  "        UI port; auto assigns an available port, 0 disables the UI. Default: 4000 for up (the UI is skipped if that port is busy), off for exec.\n"
  "  --hub-port <n|auto>\n"
  "        Emulator Hub port; auto assigns an available port, 0 disables it. Default: 4400.\n"
  "  --logging-port <n|auto>\n"
  "        Logging emulator port; auto assigns an available port, 0 disables it. Default: 4500.\n"
  "  --inspect-functions [port]\n"
  "        Enable the Node inspector or Python debugpy on loopback (port 1024-65535); without a port, or with `true`, use a free port. Python requires debugpy in the codebase venv. Default: off.\n"
  "  --log-verbosity quiet|silent|info|debug\n"
  "        quiet and silent print errors only; info adds the banner and notices; debug also prints the resolved configuration. Case-insensitive. Default: info.\n"
  "  --import <dir>\n"
  "        Import an export directory (from --export-on-exit or emulators:export) at start; it must exist. Default: start empty.\n"
  "  --export-on-exit [dir]\n"
  "        Export Firestore, Auth, Storage (live objects), and Realtime Database state to this directory when the emulators stop; without a directory, the --import directory. Refused for the working directory or a parent of it, and unavailable on Windows. Use Test World checkpoints for Pub/Sub or versioned Storage history. Default: no export.\n"
  "  --firestore-assertion-port\n"
  "        Open a read-only loopback port for test queries without composite indexes. The ready file includes firestoreAssertHost.\n"
  "  --write-missing-indexes\n"
  "        In strict profile, switches firestore.missingIndexes to \"report\" and merges missing Firestore composite indexes on exit (Ctrl-C for up, command exit for exec). Defaults to the configured indexes for (default) or firestore.indexes.json. Use --write-missing-indexes=<file> for a custom path or one named database. Default: off.\n"
  "  --plan\n"
  "        Resolve the run exactly as start-up does, print what it would do and start nothing: the project ID and where it came from, the command-line overrides, each service with its address (or why it is off), the environment variables the run sets and the inherited ones that remain, the absolute path of every rules, index and source file with the directory a relative path is resolved against, the Node or Python each Functions codebase would run on with its SDK versions, the active development defaults and the settings that have no effect. It runs `node --version` and a Python codebase's own interpreter, probes no port, and exits 1 when the run would fail for a reason it can see (a codebase that cannot start, a variable --deny-inherited-emulator-env refuses). For up and exec; capabilities accepts and ignores it. Default: off.\n"
  "  --json\n"
  "        With --plan: print the plan as JSON (planVersion 1) instead of text. Requires --plan. Default: text.\n"
  "  --deny-inherited-emulator-env\n"
  "        Refuse to start (exit 1, before anything starts) when the environment carries an emulator variable (FIRESTORE_EMULATOR_HOST, PUBSUB_EMULATOR_HOST, ...) for a service this run does not start: the command, or a Functions runner that inherits the environment, would reach whatever listens there, for example another worktree's suite. Variables of services this run starts are replaced by its own values and never refused. For up and exec; capabilities accepts and ignores it. Default: warn and keep the variable, as the official emulators:exec does.\n"
  "  --allow-inherited-emulator-env <NAME>\n"
  "        Keep this inherited emulator variable on purpose (for example PUBSUB_EMULATOR_HOST when one suite deliberately uses another's Pub/Sub): no warning and no refusal for it. May be repeated. A name that is no emulator variable is a usage error. Default: none.\n"
  "  --ready-file <file>\n"
  "        Publish endpoint discovery, including a control capability, to this private file once every listener is bound, and remove it on graceful shutdown. For tooling such as fireemu/testing. Default: none.\n"
  "  --seed <command>\n"
  "        Run a one-shot shell command once all emulators are bound (with emulator host variables set), then keep serving. Fails startup if the seed command exits non-zero. Default: none.\n"
  "  --seed-ready-file <file>\n"
  "        Publish endpoint discovery (with seed.status = \"completed\") to this private file only after --seed exits 0, and remove it on graceful shutdown. Never published if --seed fails or is interrupted. Requires --seed and a different path from --ready-file. Default: none.\n"
  "  --clock-start <rfc3339>\n"
  "        Pin the daemon virtual clock start instant (RFC 3339, e.g. 2026-01-01T00:00:00Z) and start frozen, overriding daemon.clockStart. Default: wall clock (or daemon.clockStart from configuration).\n"
  "  --owner-stdin\n"
  "        Shut down when standard input is closed. For tooling such as fireemu/testing. Default: off.\n"
  "  -h, --help\n"
  "        Print this help and exit.\n"
  "\n"
  "See also: fireemu --help\n";

static const char exec_page[] =
  "fireemu exec - start the emulators, run a command, stop them (alias: emulators:exec)\n"
  "\n"
  "usage:\n"
  "  fireemu exec [options] \"shell script\"\n"
  "  fireemu exec [options] -- <command...>\n"
  "  fireemu exec --attach [--project <id>] [--log-verbosity <level>] -- <command...>\n"
  "  fireemu exec --plan [--json] [options] -- <command...>\n"
  "  fireemu emulators:exec [options] \"shell script\"\n"
  "  fireemu emulators:exec [options] -- <command...>\n"
  "\n"
  "Starts the same emulators as `up`, runs the command with the emulator host environment variables (FIRESTORE_EMULATOR_HOST, FIREBASE_AUTH_EMULATOR_HOST, FIREBASE_STORAGE_EMULATOR_HOST, FIREBASE_DATABASE_EMULATOR_HOST, PUBSUB_EMULATOR_HOST, and others) once every listener is bound, stops everything when the command exits, and exits with the command's status. On Unix, a command ended by signal n gives 128 + n. SIGINT, SIGTERM, SIGHUP and SIGQUIT stop the run (SIGINT is forwarded to the command as SIGINT, the others as SIGTERM) and the export on exit still runs; a second stop signal of any kind at least 500 ms after the first (an earlier repeat is the same request) ends fireemu at once with 128 + n, killing the command and abandoning an export that has not finished.\n"
  "\n"
  "Like the official emulators:exec, the command inherits the parent environment, and this run's values replace the variables of the services it starts. An emulator variable for a service it does not start stays as it is (and is warned about); --deny-inherited-emulator-env refuses such a run instead, and --allow-inherited-emulator-env keeps a variable on purpose. See `environment` in `fireemu up --plan --json` for the full list without starting anything. With --attach, the command runs against an already-running suite instead of starting a new one.\n"
  "\n"
  "With \"shell script\" (the official form) the script is run by the system shell. With `--` the command is run as exactly that program and argv, without a shell. Everything after `--` belongs to the command, including --help; a `--help` inside the script text is script text.\n"
  "\n"
  "options:\n"
  "  --config <file>\n"
  "        Configuration file: TOML (.toml) or JSON (any other extension), with schemaVersion 1. For firebase.json use --firebase-json. Default: ./fireemu.toml or ./fireemu.json when neither --config nor --firebase-json is given (both present is an error; remove one), else the nearest firebase.json (see --no-config-discovery), else the built-in defaults.\n"
  "  --firebase-json <file>\n"
  "        Read ports, rules, indexes and Functions codebases from this firebase.json. Takes precedence over one referenced by --config. Default: the one ./fireemu.toml or ./fireemu.json names, else, without either, the nearest firebase.json in the current directory or a parent.\n"
  "  --profile strict|emulator\n"
  "        Override the configuration profile (default: strict). Also accepts --profile=<value>.\n"
  "  --no-config-discovery\n"
  "        Do not search for ./fireemu.toml, ./fireemu.json or the nearest firebase.json when neither --config nor --firebase-json is given; use the built-in defaults. Also silences the warning for a discovered file that was skipped because of its owner or permissions. Default: the search is on.\n"
  "  -P, --project <id|alias>\n"
  "        Project ID, or an alias from the .firebaserc next to the firebase.json (else the current directory). Default: the .firebaserc default, else daemon.authProject from --config, else demo-app.\n"
  "  --only <list>\n"
  "        Comma-separated services to start: auth, firestore, storage, functions (or functions:<codebase>), eventarc, tasks, pubsub, database, appcheck, hosting. Default: Firestore, Auth, Storage and App Check; Functions when a codebase is configured (firebase.json or --functions), and with it Eventarc and Cloud Tasks; Pub/Sub when configured (emulators.pubsub, daemon.pubsubPort or --pubsub-port); the Realtime Database when configured (emulators.database, daemon.databasePort or --database-port); Hosting when firebase.json has hosting.public.\n"
  "  --firestore-port <n>\n"
  "        Firestore port. Default: 8080 (0 picks a free port).\n"
  "  --http-port, --auth-port <n>\n"
  "        Auth (Identity Toolkit) port. Default: 9099 (0 picks a free port).\n"
  "  --storage-port <n>\n"
  "        Storage port. Default: 9199 (0 picks a free port).\n"
  "  --functions-port <n>\n"
  "        Functions port, used when a codebase is loaded. Default: 5001 (0 picks a free port).\n"
  "  --hosting-port <n>\n"
  "        Hosting port, used when firebase.json has hosting.public. Default: 5000 (0 picks a free port).\n"
  "  --eventarc-port <n>\n"
  "        Eventarc port. Eventarc starts exactly when a Functions backend is loaded; this option only sets the port. Default: 9299 (0 picks a free port).\n"
  "  --tasks-port <n>\n"
  "        Cloud Tasks port. Cloud Tasks starts exactly when a Functions backend is loaded; this option only sets the port. Default: 9499 (0 picks a free port).\n"
  "  --pubsub-port <n>\n"
  "        Pub/Sub port. Without --only, giving it also starts Pub/Sub; with --only, Pub/Sub starts only when the list names pubsub. Default: 8085 (0 picks a free port).\n"
  "  --database-port <n>\n"
  "        Realtime Database port. Without --only, giving it also starts the Realtime Database; with --only, it starts only when the list names database. Default: 9000 (0 picks a free port).\n"
  "  --functions <dir>\n"
  "        Load exactly one Functions codebase from this directory, whatever firebase.json declares. Default: the codebases firebase.json declares.\n"
  "  --ui\n"
  "        Start the UI while the command runs (exec does not start it otherwise, as in `firebase emulators:exec`). --ui-port overrides.\n"
  "  --ui-port <n|auto>\n"
  "        UI port; auto assigns an available port, 0 disables the UI. Default: 4000 for up (the UI is skipped if that port is busy), off for exec.\n"
  "  --hub-port <n|auto>\n"
  "        Emulator Hub port; auto assigns an available port, 0 disables it. Default: 4400.\n"
  "  --logging-port <n|auto>\n"
  "        Logging emulator port; auto assigns an available port, 0 disables it. Default: 4500.\n"
  "  --inspect-functions [port]\n"
  "        Enable the Node inspector or Python debugpy on loopback (port 1024-65535); without a port, or with `true`, use a free port. Python requires debugpy in the codebase venv. Default: off.\n"
  "  --log-verbosity quiet|silent|info|debug\n"
  "        quiet and silent print errors only; info adds the banner and notices; debug also prints the resolved configuration. Case-insensitive. Default: info.\n"
  "  --import <dir>\n"
  "        Import an export directory (from --export-on-exit or emulators:export) at start; it must exist. Default: start empty.\n"
  "  --export-on-exit [dir]\n"
  "        Export Firestore, Auth, Storage (live objects), and Realtime Database state to this directory when the emulators stop; without a directory, the --import directory. Refused for the working directory or a parent of it, and unavailable on Windows. Use Test World checkpoints for Pub/Sub or versioned Storage history. Default: no export.\n"
  "  --firestore-assertion-port\n"
  "        Open a read-only loopback port for test queries without composite indexes. The ready file includes firestoreAssertHost.\n"
  "  --write-missing-indexes\n"
  "        In strict profile, switches firestore.missingIndexes to \"report\" and merges missing Firestore composite indexes on exit (Ctrl-C for up, command exit for exec). Defaults to the configured indexes for (default) or firestore.indexes.json. Use --write-missing-indexes=<file> for a custom path or one named database. Default: off.\n"
  "  --plan\n"
  "        Resolve the run exactly as start-up does, print what it would do and start nothing: the project ID and where it came from, the command-line overrides, each service with its address (or why it is off), the environment variables the run sets and the inherited ones that remain, the absolute path of every rules, index and source file with the directory a relative path is resolved against, the Node or Python each Functions codebase would run on with its SDK versions, the active development defaults and the settings that have no effect. It runs `node --version` and a Python codebase's own interpreter, probes no port, and exits 1 when the run would fail for a reason it can see (a codebase that cannot start, a variable --deny-inherited-emulator-env refuses). For up and exec; capabilities accepts and ignores it. Default: off.\n"
  "  --json\n"
  "        With --plan: print the plan as JSON (planVersion 1) instead of text. Requires --plan. Default: text.\n"
  "  --deny-inherited-emulator-env\n"
  "        Refuse to start (exit 1, before anything starts) when the environment carries an emulator variable (FIRESTORE_EMULATOR_HOST, PUBSUB_EMULATOR_HOST, ...) for a service this run does not start: the command, or a Functions runner that inherits the environment, would reach whatever listens there, for example another worktree's suite. Variables of services this run starts are replaced by its own values and never refused. For up and exec; capabilities accepts and ignores it. Default: warn and keep the variable, as the official emulators:exec does.\n"
  "  --allow-inherited-emulator-env <NAME>\n"
  "        Keep this inherited emulator variable on purpose (for example PUBSUB_EMULATOR_HOST when one suite deliberately uses another's Pub/Sub): no warning and no refusal for it. May be repeated. A name that is no emulator variable is a usage error. Default: none.\n"
  "  --ready-file <file>\n"
  "        Publish endpoint discovery, including a control capability, to this private file once every listener is bound, and remove it on graceful shutdown. For tooling such as fireemu/testing. Default: none.\n"
  "  --seed <command>\n"
  "        Run a one-shot shell command once all emulators are bound (with emulator host variables set), then keep serving. Fails startup if the seed command exits non-zero. Default: none.\n"
  "  --seed-ready-file <file>\n"
  "        Publish endpoint discovery (with seed.status = \"completed\") to this private file only after --seed exits 0, and remove it on graceful shutdown. Never published if --seed fails or is interrupted. Requires --seed and a different path from --ready-file. Default: none.\n"
  "  --firestore-assertion-env\n"
  "        Export FIREEMU_FIRESTORE_ASSERT_HOST and FIREEMU_FIRESTORE_ASSERT_TOKEN to the command when available. Default: off.\n"
  "  --dump-on-failure <path>\n"
  "        When the command (or --seed) fails or is ended by a signal, write a diagnostic bundle to this file before the emulators stop: the services, recent Security Rules denials, missing indexes, Functions errors and warnings, as JSON. Credentials are replaced by [REDACTED], so the file can be kept as a CI artifact; it is readable by its owner only. Nothing is written when the command succeeds, and the exit status stays the command's. Default: none.\n"
  "  --clock-start <rfc3339>\n"
  "        Pin the daemon virtual clock start instant (RFC 3339, e.g. 2026-01-01T00:00:00Z) and start frozen, overriding daemon.clockStart. Default: wall clock (or daemon.clockStart from configuration).\n"
  "  --owner-stdin\n"
  "        Shut down when standard input is closed. For tooling such as fireemu/testing. Default: off.\n"
  "  -h, --help\n"
  "        Print this help and exit.\n"
  "\n"
  "See also: fireemu --help\n";

static const char env_page[] =
  "fireemu env - print the emulator environment variables of a running suite\n"
  "\n"
  "usage:\n"
  "  fireemu env [--project <id>] [--json | --shell]\n"
  "\n"
  "Reads the Emulator Hub locator of an already-running fireemu suite and prints its emulator environment variables (`FIRESTORE_EMULATOR_HOST`, `FIREBASE_AUTH_EMULATOR_HOST`, `FIREBASE_DATABASE_EMULATOR_HOST`, etc.) as `KEY=value`, POSIX shell exports (`--shell`), or JSON (`--json`).\n"
  "\n"
  "options:\n"
  "  -P, --project <id>\n"
  "        Project ID or .firebaserc alias of the running suite. Default: the project resolved from discovered configuration and .firebaserc (including a linked firebaseJson), else demo-app.\n"
  "  --json\n"
  "        Print the environment variables as a JSON object.\n"
  "  --shell, --export\n"
  "        Print POSIX shell `export KEY='value'` lines suitable for eval.\n"
  "  -h, --help\n"
  "        Print this help and exit.\n"
  "\n"
  "See also: fireemu --help\n";

static const char clock_page[] =
  "fireemu clock - inspect or control the virtual clock of a running suite\n"
  "\n"
  "usage:\n"
  "  fireemu clock [--project <id>] <get | advance <duration> | freeze | resume | set <iso-instant> [--allow-backwards]>\n"
  "\n"
  "Controls the virtual clock of an already-running fireemu suite via its Control API. Supports `get` (default), `advance <duration>` (e.g. `5m`, `30s`, `PT61S`), `freeze`, `resume`, and `set <iso-instant>`.\n"
  "\n"
  "options:\n"
  "  -P, --project <id>\n"
  "        Project ID or .firebaserc alias of the running suite whose virtual clock to control. Default: the project resolved from discovered configuration and .firebaserc (including a linked firebaseJson), else demo-app.\n"
  "  --allow-backwards\n"
  "        Allow `clock set` to move the virtual clock backwards in time.\n"
  "  -h, --help\n"
  "        Print this help and exit.\n"
  "\n"
  "See also: fireemu --help\n";

static const char ctl_page[] =
  "fireemu ctl - send an authenticated request to a running suite's Control API\n"
  "\n"
  "usage:\n"
  "  fireemu ctl [--project <id>] <GET|POST|PUT|PATCH|DELETE> <path> [json-body]\n"
  "  fireemu ctl [--project <id>] diagnose\n"
  "\n"
  "Sends an authenticated HTTP request (using the running suite's control token from the Emulator Hub locator) to the Control API and prints the JSON response.\n"
  "\n"
  "`diagnose` prints the diagnostic bundle that `exec --dump-on-failure` writes: the services, recent Security Rules denials, missing indexes, Functions errors and warnings, with credentials replaced by [REDACTED].\n"
  "\n"
  "options:\n"
  "  -P, --project <id>\n"
  "        Project ID or .firebaserc alias of the running suite to send the Control API request to. Default: the project resolved from discovered configuration and .firebaserc (including a linked firebaseJson), else demo-app.\n"
  "  -h, --help\n"
  "        Print this help and exit.\n"
  "\n"
  "See also: fireemu --help\n";

static const char export_page[] =
  "fireemu emulators:export - export the state of a running suite to a directory\n"
  "\n"
  "usage:\n"
  "  fireemu emulators:export <dir> [options]\n"
  "\n"
  "Asks the suite that is already running for the project (found through its Emulator Hub locator file) to write its state to <dir>, in the format --import reads. Not available on Windows.\n"
  "\n"
  "options:\n"
  "  -P, --project <id>\n"
  "        Project ID or .firebaserc alias of the running suite. Default: the project resolved from discovered configuration and .firebaserc (including a linked firebaseJson), else demo-app.\n"
  "  -f, --force\n"
  "        Overwrite a non-empty destination. Default: refused.\n"
  "  -h, --help\n"
  "        Print this help and exit.\n"
  "\n"
  "See also: fireemu --help\n";

static const char doctor_page[] =
  "fireemu doctor - check the installation: binary, UI, Functions runner, Node.js\n"
  "\n"
  "usage:\n"
  "  fireemu doctor [--connect <control url> | --export-dir <path>]\n"
  "\n"
  "Reports the Fireemu binary, UI, Functions runner and the Node.js that Functions would run on (FIREEMU_NODE, else the first node on PATH or in VOLTA_HOME, chosen by the code Functions start-up uses, not the node a shell finds), and suggests a remedy for each problem. A codebase's runtime or engines.node can select another installed Node; `fireemu up --plan` shows the one each codebase gets.\n"
  "\n"
  "options:\n"
  "  --export-dir path\n"
  "        Inspect an export destination and its ancestors without starting a daemon or changing files. Export checks again when it writes. Cannot be combined with --connect.\n"
  "  --connect http://127.0.0.1:<port>\n"
  "        Also report what a running suite says, through its control URL (the control port is printed at startup). Default: only the offline report.\n"
  "  -h, --help\n"
  "        Print this help and exit.\n"
  "\n"
  "See also: fireemu --help\n";

static const char capabilities_page[] =
  "fireemu capabilities - print the capability manifest of the resolved profile as JSON\n"
  "\n"
  "usage:\n"
  "  fireemu capabilities [options]\n"
  "\n"
  "Prints the capability manifest for the profile the options resolve to. The profile comes from the discovered configuration or --config. An explicit --profile overrides it. Startup options are validated and ignored.\n"
  "\n"
  "options:\n"
  "  --profile strict|emulator\n"
  "        Override the configured profile for this manifest.\n"
  "  --config <path>\n"
  "        Path to fireemu.toml or fireemu.json (determines the profile)\n"
  "  --firebase-json <path>\n"
  "        Path to firebase.json\n"
  "  --no-config-discovery\n"
  "        Do not auto-discover fireemu.toml, fireemu.json or firebase.json in the current directory\n"
  "  -P, --project <id|alias>\n"
  "        Project ID or .firebaserc alias\n"
  "  -h, --help\n"
  "        Print this help and exit.\n"
  "\n"
  "See also: fireemu --help\n";

static const char config_page[] =
  "fireemu config - show every configuration key with its value and source, lint for keys with no effect, or print the configuration schema\n"
  "\n"
  "usage:\n"
  "  fireemu config show [--config <path>] [--firebase-json <path>] [--only <services>] [--changed|--explicit] [--json]\n"
  "  fireemu config lint [--config <path>] [--firebase-json <path>] [--only <services>] [--json] [--deny-ineffective] [--deny-skipped-services] [--allow <key>]... [--allow-file <path>]\n"
  "  fireemu config schema [--out <path>]\n"
  "\n"
  "Loads the configuration files and defaults as up does, without the command-line overrides of up (--project, --only, the port flags), and without starting the emulators. Prints every schema leaf in schema order. Missing values are (unset), or null in JSON with source unset; values unavailable from the runtime use explicit file values or defaults marked default (schema).\n"
  "\n"
  "`config lint` loads the configuration the same way (a configuration the daemon refuses fails with the same message) and lists the keys it sets that the daemon accepts but does not read, with the note `up` prints for each. With --deny-ineffective it exits 1 when any such key is not covered by --allow or --allow-file, so a CI job can fail on a setting that does nothing. Allowed keys are listed and do not fail.\n"
  "\n"
  "`config schema` prints the JSON Schema this binary validates configuration with, byte for byte, offline, for an editor or a tool that must see the schema of the installed version. `fireemu init` of a released binary writes the schema URL of its release into the files it generates (a build from source writes the main location).\n"
  "\n"
  "options:\n"
  "  --config <path>\n"
  "        Load this configuration, as fireemu up does. Default: discover fireemu.toml or fireemu.json, else the nearest firebase.json.\n"
  "  --firebase-json <path>\n"
  "        Load this firebase.json, overriding a reference in the canonical configuration.\n"
  "  --json\n"
  "        show: print key, value, source and description records as JSON. lint: print the report as JSON. Default: plain text.\n"
  "  --only <services>\n"
  "        show only: report the App Check state in effect (the effective object under appCheck.enabled) for these products, as fireemu up --only selects them. Default: every product.\n"
  "  --changed\n"
  "        show only: omit default and unset keys, printing only explicit, discovered, profile-derived, and productionExact-changed settings.\n"
  "  --explicit\n"
  "        show only: print only settings explicitly provided by configuration files, flags, or .firebaserc.\n"
  "  --deny-ineffective\n"
  "        lint only: exit 1 when the configuration sets a key that is accepted but has no effect and no --allow entry covers it. Default: the report is informational and the exit code is 0.\n"
  "  --deny-skipped-services\n"
  "        lint only: exit 1 when a configured service (such as Hosting) is skipped due to a configuration error. Use --only to intentionally exclude a service.\n"
  "  --allow <key>\n"
  "        lint only: a key (or prefix.* for every key below prefix) that may be set although it has no effect, for example a key kept for a later release. May be repeated. Default: none.\n"
  "  --allow-file <path>\n"
  "        lint only: read --allow entries from a UTF-8 file (a byte order mark and CRLF line endings are accepted), one per line; blank lines and # comments are ignored.\n"
  "  --out <path>\n"
  "        `config schema` only: write the schema to this file, replacing a regular file atomically; a symbolic link is refused. Default: print it to standard output.\n"
  "  -h, --help\n"
  "        Print this help and exit.\n"
  "\n"
  "See also: fireemu --help\n";

/* End help pages */
#endif

typedef struct {
  const char *name;
  help_page_t page;
  const char *required[40];
} topic_t;

static const topic_t topics[] = {
  {"init", init_page, {"--profile", "--firebase-json", "--from-project", "--from-bundle", "--output", "--quota-project", NULL}},
  {"up", up_page, {"-c", "--token", "--account", "--profile", "--config", "--firebase-json", "-P", "--project", "--only", "--firestore-port", "--http-port", "--auth-port", "--storage-port", "--functions-port", "--hosting-port", "--eventarc-port", "--tasks-port", "--pubsub-port", "--database-port", "--functions", "--ui-port", "--hub-port", "--logging-port", "--log-verbosity", "--import", "--allow-inherited-emulator-env", "--ready-file", "--seed", "--seed-ready-file", "--clock-start", NULL}},
  {"exec", exec_page, {"-c", "--token", "--account", "--profile", "--config", "--firebase-json", "-P", "--project", "--only", "--firestore-port", "--http-port", "--auth-port", "--storage-port", "--functions-port", "--hosting-port", "--eventarc-port", "--tasks-port", "--pubsub-port", "--database-port", "--functions", "--ui-port", "--hub-port", "--logging-port", "--log-verbosity", "--import", "--allow-inherited-emulator-env", "--ready-file", "--seed", "--seed-ready-file", "--clock-start", "--dump-on-failure", NULL}},
  {"env", env_page, {"-P", "--project", NULL}},
  {"clock", clock_page, {"-P", "--project", NULL}},
  {"ctl", ctl_page, {"-P", "--project", NULL}},
  {"emulators:export", export_page, {"-P", "--project", NULL}},
  {"doctor", doctor_page, {"--export-dir", "--connect", NULL}},
  {"capabilities", capabilities_page, {"--profile", "--config", "--firebase-json", "-P", "--project", NULL}},
  {"config", config_page, {"--config", "--firebase-json", "--only", "--allow", "--allow-file", "--out", NULL}},
};

static const char usage[] =
  "usage: fireemu init [--profile strict|emulator] [--firebase-json <file>] [--interactive|--yes|--no-interactive] [--force]\n"
  "       fireemu up|emulators:start [--config <file>] [--firebase-json <file>] [--no-config-discovery] [--profile strict|emulator] [--project <id|alias>] [--only auth,firestore,storage,functions,eventarc,tasks,pubsub,database,hosting,appcheck] [--firestore-port <n>] [--http-port <n>] [--storage-port <n>] [--functions-port <n>] [--hosting-port <n>] [--eventarc-port <n>] [--tasks-port <n>] [--pubsub-port <n>] [--database-port <n>] [--functions <dir>] [--ui-port <n|auto>] [--hub-port <n|auto>] [--logging-port <n>] [--inspect-functions [port]] [--log-verbosity quiet|silent|info|debug] [--import <dir>] [--export-on-exit [dir]] [--ready-file <file>]\n"
  "       fireemu exec|emulators:exec [--config <file>] [--firebase-json <file>] [--no-config-discovery] [--profile strict|emulator] [--project <id|alias>] [--only auth,firestore,storage,functions,eventarc,tasks,pubsub,database,hosting,appcheck] [--firestore-port <n>] [--http-port <n>] [--storage-port <n>] [--functions-port <n>] [--hosting-port <n>] [--eventarc-port <n>] [--tasks-port <n>] [--pubsub-port <n>] [--database-port <n>] [--functions <dir>] [--ui-port <n|auto>] [--hub-port <n|auto>] [--logging-port <n>] [--inspect-functions [port]] [--log-verbosity quiet|silent|info|debug] [--import <dir>] [--export-on-exit [dir]] [--ready-file <file>] [--dump-on-failure <path>] [--ui] \"shell script\"\n"
  "       fireemu exec|emulators:exec [--config <file>] [--firebase-json <file>] [--no-config-discovery] [--profile strict|emulator] [--project <id|alias>] [--only auth,firestore,storage,functions,eventarc,tasks,pubsub,database,hosting,appcheck] [--firestore-port <n>] [--http-port <n>] [--storage-port <n>] [--functions-port <n>] [--hosting-port <n>] [--eventarc-port <n>] [--tasks-port <n>] [--pubsub-port <n>] [--database-port <n>] [--functions <dir>] [--ui-port <n|auto>] [--hub-port <n|auto>] [--logging-port <n>] [--inspect-functions [port]] [--log-verbosity quiet|silent|info|debug] [--import <dir>] [--export-on-exit [dir]] [--ready-file <file>] [--dump-on-failure <path>] [--ui] -- <command...>\n"
  "       fireemu emulators:export <dir> [--project <id>] [--force]\n"
  "       fireemu doctor\n"
  "       fireemu capabilities\n"
  "       fireemu --version\n"
  "       fireemu --help | fireemu help <command>\n"
  "\n"
  "run `fireemu --help` for the commands, or `fireemu <command> --help` for the options of one\n";

int femu_cli_usage(void) {
  fputs(usage, stderr);
  return 2;
}

/* The command that starts what other tools call by this name, or the one a typing slip came from. NULL: none is close. */
static const char *closest_command(const char *name) {
  static const struct { const char *typed, *command; } aliases[] = {
    {"start", "up"}, {"serve", "up"}, {"emulators", "up"}, {"run", "exec"}, {"test", "exec"}, {"export", "emulators:export"},
  };
  for (size_t i = 0; i < sizeof aliases / sizeof aliases[0]; i++)
    if (!strcmp(aliases[i].typed, name)) return aliases[i].command;
  size_t len = strlen(name), best = SIZE_MAX;
  const char *found = NULL;
  for (size_t t = 0; t < sizeof topics / sizeof topics[0] + 2U; t++) {
    size_t extra = t - sizeof topics / sizeof topics[0];
    const char *command = t < sizeof topics / sizeof topics[0] ? topics[t].name : extra ? "emulators:exec" : "emulators:start";
    size_t n = strlen(command);
    size_t prefix = femu_bytes_common((const uint8_t *)name, len, (const uint8_t *)command, n);
    size_t suffix = cli_common_suffix((const uint8_t *)name, len, (const uint8_t *)command, n, (len < n ? len : n) - prefix);
    size_t gap = cli_typo_gap(len, n, prefix, suffix);
    if (!cli_typo_better(gap, len, best)) continue;
    best = gap;
    found = command;
  }
  return found;
}

int femu_cli_unknown_command(const char *name) {
  if (*name == '-') return femu_cli_usage();
  const char *command = closest_command(name);
  if (command)
    femu_diagnostic_line("error: unknown command '%s'. Did you mean '%s'? Run 'fireemu --help' for usage.", name, command);
  else
    femu_diagnostic_line("error: unknown command '%s'. Run 'fireemu --help' for usage.", name);
  return 2;
}

/* Skip required option values just as the help scanner does. */
int femu_cli_supervised_up(int argc, char **argv) {
  if (argc < 2 || (strcmp(argv[1], "up") && strcmp(argv[1], "emulators:start"))) return 0;
  for (int i = 2; i < argc;) {
    const char *arg = argv[i];
    if (!strcmp(arg, "--firestore-assertion-env")) return 1;
    if (cli_help_supervised(!strcmp(arg, "--attach"), !strncmp(arg, "--inspect-functions=", sizeof("--inspect-functions=") - 1),
                            !strcmp(arg, "--plan"), !strcmp(arg, "--json"), !strcmp(arg, "--seed"),
                            !strcmp(arg, "--seed-ready-file"), !strcmp(arg, "--deny-inherited-emulator-env"),
                            !strcmp(arg, "--allow-inherited-emulator-env"))) return 1;
    bool required = false;
    for (size_t t = 0; t < sizeof topics / sizeof topics[0]; t++) {
      if (topics[t].page != up_page) continue;
      for (size_t j = 0; topics[t].required[j]; ++j)
        if (!strcmp(arg, topics[t].required[j])) { required = true; break; }
    }
    i = cli_help_next(i, argc, required);
  }
  return 0;
}

static int print_help(help_page_t topic) {
#ifndef FEMU_NO_ZLIB
  unsigned char pages[HELP_SIZE];
  uLongf size = sizeof pages;
  if (uncompress(pages, &size, compressed_help, sizeof compressed_help) != Z_OK ||
      size != sizeof pages || topic >= size || pages[size - 1] != 0) {
    fputs("error: cannot decompress help\n", stderr);
    return 1;
  }
  const char *page = (const char *)pages + topic;
#else
  const char *page = topic;
#endif
  bool write_failed = fputs(page, stdout) == EOF;
  bool flush_failed = !write_failed && fflush(stdout) == EOF;
  if (cli_help_write_status(write_failed, flush_failed, !write_failed && !flush_failed && ferror(stdout))) {
    fputs("error: cannot write help to stdout\n", stderr);
    return 1;
  }
  return 0;
}

/* Return -1 to leave ordinary commands to the existing dispatcher. */
int femu_cli_help(int argc, char **argv) {
  if (argc < 2) return femu_cli_usage();
  bool explicit_help = !strcmp(argv[1], "help");
  if (explicit_help && argc > 3) {
    fputs("error: usage: fireemu help [command]\n", stderr);
    return 2;
  }
  if (cli_help_overall(argc, explicit_help, help_flag(argv[1], strlen(argv[1])),
                       explicit_help && argc == 3 && help_flag(argv[2], strlen(argv[2])))) {
    return print_help(overall);
  }
  const char *name = argv[explicit_help ? 2 : 1];
  if (!strcmp(name, "emulators:start")) name = "up";
  if (!strcmp(name, "emulators:exec")) name = "exec";
  for (size_t t = 0; t < sizeof topics / sizeof topics[0]; t++) {
    const topic_t *topic = &topics[t];
    if (strcmp(topic->name, name)) continue;
    if (!explicit_help) {
      int i = 2;
      while (i < argc && !help_flag(argv[i], strlen(argv[i]))) {
        const char *arg = argv[i];
        bool required = false;
        if (topic->page == exec_page && !strcmp(arg, "--")) return -1;
        for (size_t j = 0; topic->required[j]; j++) {
          if (!strcmp(arg, topic->required[j])) {
            required = true;
            break;
          }
        }
        i = cli_help_next(i, argc, required);
      }
      if (i >= argc) return -1;
    }
    return print_help(topic->page);
  }
  if (explicit_help) {
    fprintf(stderr, "error: unknown command %s; the commands are init, up, exec, env, clock, ctl, emulators:export, doctor, capabilities, config, emulators:start, emulators:exec\n", name);
    return 2;
  }
  if (argc == 3 && help_flag(argv[2], strlen(argv[2]))) {
    if (!strcmp(name, "--version") || !strcmp(name, "-V") || !strcmp(name, "version"))
      fputs("error: usage: fireemu --version\n", stderr);
    else
      return femu_cli_unknown_command(name);
    return 2;
  }
  return -1;
}
