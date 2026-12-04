import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { PLATFORMS, packageName } from "../platforms/platforms.mjs";
import { selectMatrix } from "./matrix.mjs";

const scriptPath = resolve(dirname(fileURLToPath(import.meta.url)), "matrix.mjs");

test("default matrix lists every published platform in declaration order", () => {
  const all = selectMatrix();
  assert.deepEqual(selectMatrix([]), all);
  assert.equal(all.length, PLATFORMS.length);
  assert.deepEqual(
    all.map((entry) => [entry.name, entry.package, entry.target, entry.cross]),
    PLATFORMS.map((p) => [p.name, packageName(p), p.target, p.cross]),
  );

  const cli = spawnSync(process.execPath, [scriptPath], { encoding: "utf8" });
  assert.equal(cli.status, 0, cli.stderr);
  assert.equal(cli.stdout, `${JSON.stringify(all)}\n`);
});

test("importing matrix.mjs as a library has no stdout or argv side effects", () => {
  const url = pathToFileURL(scriptPath).href;
  for (const extra of [[], ["--", "--unrelated-flag"]]) {
    const imported = spawnSync(
      process.execPath,
      ["--input-type=module", "-e", `await import(${JSON.stringify(url)});`, ...extra],
      { encoding: "utf8" },
    );
    assert.equal(imported.status, 0, imported.stderr);
    assert.equal(imported.stdout, "");
    assert.equal(imported.stderr, "");
  }
});

test("--only and --exclude partition the published platforms around linux-x64", () => {
  const only = selectMatrix(["--only", "linux-x64"]);
  const rest = selectMatrix(["--exclude", "linux-x64"]);

  assert.deepEqual(only.map((entry) => entry.name), ["linux-x64"]);
  assert.equal(rest.some((entry) => entry.name === "linux-x64"), false);
  assert.equal(only.length + rest.length, PLATFORMS.length);
  assert.deepEqual(
    [...only, ...rest].map((entry) => entry.name).sort(),
    PLATFORMS.map((p) => p.name).sort(),
  );

  const cliExclude = spawnSync(process.execPath, [scriptPath, "--exclude", "linux-x64"], {
    encoding: "utf8",
  });
  assert.equal(cliExclude.status, 0, cliExclude.stderr);
  assert.equal(cliExclude.stdout, `${JSON.stringify(rest)}\n`);
});

test("malformed flags, conflicting filters, and unknown platform names are refused", () => {
  for (const badArgs of [
    ["--only"],
    ["--exclude"],
    ["--only", "--exclude"],
    ["--only", ""],
    ["--only", "unknown-os"],
    ["--exclude", "unknown-os"],
    ["--only", "linux-x64", "--exclude", "darwin-x64"],
    ["--unknown", "linux-x64"],
    ["linux-x64"],
  ]) {
    assert.throws(() => selectMatrix(badArgs), /usage|unknown/i, badArgs.join(" "));
  }

  const cliBad = spawnSync(process.execPath, [scriptPath, "--only", "unknown-os"], {
    encoding: "utf8",
  });
  assert.notEqual(cliBad.status, 0);
  assert.match(cliBad.stderr, /unknown platform/i);
});
