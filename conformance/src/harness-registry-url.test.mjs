import assert from "node:assert/strict";
import test from "node:test";
import { importClosure } from "./harness-registry.mjs";

test("module-relative data files are leaves even when not JSON", () => {
  const files = {
    "src/sub/x.mjs":
      'readFileSync(new URL("../data.bin", import.meta.url)); new URL("./ignore", other.url); new Thing(name, import.meta.url); new URL(name, import.meta.other); new URL("./dir../data", import.meta.url);',
    "src/sub/dir../data": "leaf",
    "src/data.bin": "this is not JS",
  };
  assert.deepEqual(
    importClosure("sub/x.mjs", (p) => files[p]),
    ["data.bin", "sub/dir../data", "sub/x.mjs"],
  );
});

test("unresolved module-relative reads refuse a hop", () => {
  for (const arg of [
    "name",
    "42",
    '""',
    '"/abs"',
    '"./x?y"',
    '"../../outside"',
    '".."',
    '" ./x"',
    '"./missing"',
    '"https://example.com"',
  ]) {
    assert.throws(
      () =>
        importClosure("x.mjs", (p) =>
          p === "src/x.mjs"
            ? `readFileSync(new URL(${arg}, import.meta.url))`
            : p === "src/missing"
              ? undefined
              : "data",
        ),
      /URL|missing/,
    );
  }
});

test("computed access to the URL property also records literal files", () => {
  const files = {
    "src/x.mjs": 'new URL("./data", import.meta["url"]); new URL(name, import.meta["other"]);',
    "src/data": "leaf",
  };
  assert.deepEqual(
    importClosure("x.mjs", (p) => files[p]),
    ["data", "x.mjs"],
  );
});
