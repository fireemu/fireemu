---
title: Environment variables
description: Look up the environment variables Fireemu sets for your command and for Functions code, and the ones it reads.
---

This list is taken from the source of the `fireemu` binary and the npm package. Anything not listed here is an implementation detail and may change.

## Set by `fireemu exec`

`exec` passes the running emulators’ variables to the command in the same format as `firebase emulators:exec`. It sets `METADATA_SERVER_DETECTION=none` only if the variable is unset, preserving even an empty string. This avoids a roughly 20-second wait while Google Cloud SDKs look for the GCE metadata server offline.

Variables for emulators that are not selected are left as your environment had them, so a missing emulator never sends an SDK to production by accident. `exec` prints a warning for each one, and `--deny-inherited-emulator-env` refuses the run instead (see [Inherited emulator variables](../cli/#inherited-emulator-variables)).

| Variable | Value | When |
|---|---|---|
| `FIRESTORE_EMULATOR_HOST`, `FIREBASE_FIRESTORE_EMULATOR_ADDRESS` | Firestore `host:port` | Firestore runs |
| `FIREBASE_AUTH_EMULATOR_HOST` | Authentication `host:port` | Authentication runs |
| `FIREBASE_STORAGE_EMULATOR_HOST` | Storage `host:port` | Storage runs |
| `STORAGE_EMULATOR_HOST` | Storage URL (`http://host:port`) for the Cloud Storage client libraries. With Storage App Check `enforced` and `appCheck.storageServerRequests` set to `"capability"` it also carries a per-run Admin capability (see [App Check](../../products/app-check/)) | Storage runs |
| `FIREBASE_DATABASE_EMULATOR_HOST` | Realtime Database `host:port` | The Realtime Database runs |
| `PUBSUB_EMULATOR_HOST` | Pub/Sub `host:port` | Pub/Sub runs |
| `CLOUD_EVENTARC_EMULATOR_HOST` | Eventarc URL (`http://host:port`) | Functions run |
| `CLOUD_TASKS_EMULATOR_HOST` | Cloud Tasks `host:port` | Functions run |
| `FIREEMU_FUNCTIONS_HOST` | Functions `host:port` | Functions run |
| `FIREEMU_APP_CHECK_EMULATOR_HOST`, `FIREEMU_APP_CHECK_JWKS_URL` | App Check exchange host and JWKS URL | App Check is available (see [App Check](../../products/app-check/)) |
| `FIREBASE_EMULATOR_HUB` | Emulator Hub `host:port` | The Hub runs |
| `FIREBASE_LOGGING_EMULATOR_HOST` | Logging emulator `host:port` | The Logging emulator runs |
| `GCLOUD_PROJECT`, `GOOGLE_CLOUD_PROJECT` | The project ID | Always |
| `FIREBASE_CONFIG` | Set from the project ID | Unless your environment already has it |
| `FIREEMU_CONTROL_URL` | Base URL of the control API, ending in `/v1/` | Always |
| `FIREEMU_CONTROL_TOKEN` | Bearer token for the control API; used by `fireemu/testing` and by the scripts in [Cloud Firestore](../../products/firestore/#fail-a-ci-job-on-a-missing-index) | Always |

`fireemu up` does not set variables in your shell. Its startup output prints each `host:port` (for example `FIRESTORE_EMULATOR_HOST=127.0.0.1:8080`), and the Emulator UI shows them on the Overview page under "Environment for SDKs".

## Set for Functions code

A Functions codebase runs with the same emulator host variables for the services that are running, plus `FUNCTIONS_EMULATOR=true`, the project ID variables and `FIREBASE_CONFIG`.

Only a short list of variables is inherited from the daemon. Credentials are withheld on purpose: `GOOGLE_APPLICATION_CREDENTIALS`, `FIREBASE_TOKEN` and `CLOUDSDK_*` do not reach function code. The `FIREEMU_RUNNER*` variables are internal.

## Read by Fireemu

| Variable | Effect |
|---|---|
| `FIREEMU_BINARY_PATH` | The `fireemu` launcher runs this binary instead of the platform package's. For a platform without a published binary, or a binary you built. |
| `FIREEMU_NODE` | Absolute path of the Node.js executable that runs Functions codebases. Refused when it is not an absolute path to an executable file. Without it, Fireemu looks for `node` in the `PATH` directories (and Volta's, see `VOLTA_HOME`). |
| `FIREEMU_RUNNER_NODE`, `FIREEMU_RUNNER_PYTHON` | Path of a Functions runner script (`index.mjs`, `runner.py`) to use instead of the bundled one. An error when the file does not exist. |
| `FIREEMU_MAX_WORLDS` | Maximum number of active cloned Test Worlds per daemon (`1` to `1024`, default `32`). Overrides `daemon.maxWorlds`. |
| `FIREEMU_WORLD_THREADS` | Number of on-demand shard reactor threads for cloned Test Worlds (`"auto"`, or `0` to `256`; `0` runs clones inline on the parent event loop). Overrides `daemon.worldThreads`. |
| `FIREEMU_WORKER_THREADS` | Number of async worker threads, 1 to 64. Default: the number of available cores, at most 4. |
| `FIREEMU_MAX_BLOCKING_THREADS` | Upper bound of blocking threads, 1 to 512. Default: 64. |
| `FIREEMU_CONTROL_TOKEN` | `fireemu doctor --connect` sends it as the bearer token to the control API. Inside `fireemu exec` it is already set. |
| `FIREBASE_CONFIG` | When `exec` finds it set, it keeps your value instead of writing one from the project ID. |
| `PATH`, `VOLTA_HOME` | Where Node.js is looked for when `FIREEMU_NODE` is not set. |
| `HOME`, `XDG_CACHE_HOME`, `LOCALAPPDATA` | Where the cache of the Authentication session signing key is kept (an owner-only directory); without a usable cache the key is generated in memory at each start. |
| `SUDO_UID` | When Fireemu runs as root, the user named here is also a trusted owner of discovered configuration files. See [file ownership checks](../../guides/configuration/#file-ownership-checks). |
| `ComSpec` | On Windows, the shell that runs the script form of `fireemu exec "script"`. Default: `cmd.exe`. |
| `FIREEMU_TRACE_WEBCHANNEL`, `FIREEMU_TRACE_STORAGE` | Any value prints a request trace (`[webchannel] ...`, `[storage] ...`) on standard error, for diagnosing a client problem. Not for regular runs. |
| `NO_COLOR` | Any non-empty value turns off the colour of the terminal output (the startup banner and listener table, `error:`, `warning:` and `note:` lines, Functions log lines and other messages printed while it runs, shutdown lines). The Emulator UI and the Logging emulator never receive colour codes. It wins over the variables below. |
| `CLICOLOR_FORCE`, `FORCE_COLOR` | Any non-empty value other than `0` and `false` turns the colour on even when the output is not a terminal, so redirected output (a pipe, a log file) is coloured too; leave them unset when the output is parsed or stored. |
| `CLICOLOR`, `TERM` | `CLICOLOR=0` and `TERM=dumb` turn the colour off on a terminal. Without any of these variables the output is coloured only when it goes to a terminal; on Windows only in a terminal that interprets ANSI sequences (`TERM` set, `ANSICON`, or `ConEmuANSI=ON`), so set `CLICOLOR_FORCE=1` to colour Windows Terminal. |
