#!/usr/bin/env node
// The `fireemu` launcher: find the binary for this platform and supervise it.
//
// `fireemu` itself carries no binary. Each platform's daemon ships in its own package
// (`@fireemu/darwin-arm64` and friends), declared here as an optional dependency with an `os`
// and `cpu` of its own, so npm installs exactly one of them and skips the rest. There is no
// postinstall step and nothing is downloaded at install time: an `npm install` that resolved
// from a cache or a private registry is a complete, offline-capable installation.
//
// The supported list this prints when nothing matched is read out of the installed
// `package.json` rather than hard-coded, so it always names the platforms that were actually
// published beside this launcher.

import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { resolveBinary, ensureExecutable } from "../binary.mjs";
import { constants as osConstants, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));

/** This launcher's own manifest: the version, and the platforms published with it. */
function manifest() {
  return JSON.parse(readFileSync(join(here, "..", "package.json"), "utf8"));
}

/** `@fireemu/<os>-<arch>` for the platform this process runs on. */
function platformPackage() {
  return `@fireemu/${process.platform}-${process.arch}`;
}

/** The error a user can act on: what this host is, and what was published. */
function noBinaryMessage() {
  const supported = Object.keys(manifest().optionalDependencies ?? {})
    .toSorted()
    .map((name) => `  ${name}`)
    .join("\n");
  const pkg = platformPackage();
  return [
    `fireemu has no binary for ${process.platform}-${process.arch}.`,
    "",
    `It looked for the package ${pkg}, which is not installed. Supported platforms:`,
    supported,
    "",
    "If your platform is on that list, the install skipped the optional dependency. This is",
    "usually one of:",
    "  - an install run with --no-optional, --omit=optional or --ignore-optional;",
    "  - a lockfile created on another platform and installed with --frozen-lockfile;",
    "  - a private registry or offline cache that does not mirror the @fireemu scope.",
    "",
    `Reinstall with optional dependencies enabled, or install ${pkg} directly.`,
    "If your platform is not on that list, fireemu does not publish a binary for it yet;",
    "build one from source (https://github.com/fireemu/fireemu) and point",
    "FIREEMU_BINARY_PATH at it.",
  ].join("\n");
}

function main() {
  const binary = resolveBinary();
  if (!binary) {
    process.stderr.write(`${noBinaryMessage()}\n`);
    process.exit(1);
  }
  ensureExecutable(binary.path);
  // Keep terminal I/O and the foreground process group intact. PID-directed signals only
  // reach this launcher, so forward them and wait for the daemon's own shutdown to finish.
  //
  // The handlers are registered before the daemon is spawned: a signal that reached the launcher
  // between spawn() and process.on() would kill it with the default action and orphan the daemon.
  // Node runs a handler on the event loop, after main() has returned, so `child` exists by then.
  //
  // SIGHUP (a closed terminal, a dropped SSH session) and SIGQUIT are stop requests too: the
  // daemon runs its graceful shutdown, export on exit included, for all four.
  //
  // One Ctrl-C reaches the daemon twice: from the terminal, which signals the whole foreground
  // group, and from the forward below. The daemon takes a repeat within half a second for the
  // same request and a later one for a second request, which stops it at once without the export
  // on exit. A launcher that was late (suspended, or its event loop starved) must therefore not
  // forward a signal the daemon has already acted on: the daemon creates `stopAcknowledged` when
  // its shutdown begins, and the first signal is not forwarded once that file exists. The check
  // is synchronous, so nothing can run between it and the forward. Every later signal is
  // forwarded: it is a second request. The acknowledgement counts only while it is fresh
  // (STOP_ACKNOWLEDGEMENT_FRESH_MS): a first signal that reaches the launcher alone long after
  // a signal sent to the daemon alone began its shutdown is a second request and is forwarded.
  // Inside that time it is taken for the same request; send it again to stop at once.
  const STOP_ACKNOWLEDGEMENT_FRESH_MS = 5000;
  let child;
  let signalsSeen = 0;
  let acknowledgementDir;
  const env = { ...process.env };
  if (process.platform !== "win32") {
    try {
      acknowledgementDir = mkdtempSync(join(tmpdir(), "fireemu-stop-"));
      env.FIREEMU_LAUNCHER_PID = String(process.pid);
      env.FIREEMU_STOP_ACK_FILE = join(acknowledgementDir, "acknowledged");
    } catch {
      // No temporary directory: every signal is forwarded, as before.
      delete env.FIREEMU_LAUNCHER_PID;
      delete env.FIREEMU_STOP_ACK_FILE;
    }
  }
  const stopAcknowledged = () => {
    if (env.FIREEMU_STOP_ACK_FILE === undefined) return false;
    try {
      const age = Date.now() - statSync(env.FIREEMU_STOP_ACK_FILE).mtimeMs;
      return age < STOP_ACKNOWLEDGEMENT_FRESH_MS;
    } catch {
      return false;
    }
  };
  const removeAcknowledgement = () => {
    try {
      if (acknowledgementDir) rmSync(acknowledgementDir, { recursive: true, force: true });
    } catch {
      // A leftover temporary directory must not change the daemon's reported result.
    }
  };
  process.on("exit", removeAcknowledgement);
  for (const signal of ["SIGTERM", "SIGINT", "SIGHUP", "SIGQUIT"]) {
    process.on(signal, () => {
      // Windows delivers console Ctrl-C to the child directly; child.kill would forcefully
      // terminate it instead of requesting graceful shutdown. Only wait on that platform.
      if (process.platform === "win32") return;
      signalsSeen += 1;
      if (signalsSeen === 1 && stopAcknowledged()) return;
      // Do not use child.killed here: it means a signal was sent, not that the child exited.
      if (child.exitCode === null && child.signalCode === null) child.kill(signal);
    });
  }
  child = spawn(binary.path, process.argv.slice(2), {
    env,
    stdio: "inherit",
    windowsHide: false,
  });
  child.on("error", (error) => {
    if (child.pid) {
      // A failed signal delivery must not orphan a daemon that is still running.
      process.stderr.write(`fireemu could not signal the daemon: ${error.message}\n`);
      return;
    }
    const reason =
      error.code === "ENOENT"
        ? `${binary.path} does not exist (from ${binary.from})`
        : `${binary.path}: ${error.message}`;
    process.stderr.write(`fireemu could not start the daemon: ${reason}\n`);
    process.exit(1);
  });
  child.on("exit", (code, signal) => {
    if (signal) {
      // Report the death the way a shell does, so `fireemu ... ; echo $?` matches running the
      // daemon directly.
      const number = osConstants.signals[signal] ?? 0;
      process.exit(128 + number);
    }
    process.exit(code ?? 1);
  });
}

main();
