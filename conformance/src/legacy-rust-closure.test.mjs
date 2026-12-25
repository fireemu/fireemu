// The reader of the archived Rust evidence against the digests the closure lock pins.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { readArchivedFiles, readRepositoryFile, repositoryFileExists } from "./legacy-rust.mjs";

const LOCK = "spec/compatibility/closure/record-digests.json";
const lock = JSON.parse(readRepositoryFile(LOCK));

test("every archived record is read with its pinned digest", () => {
  const records = Object.entries(lock.legacyRust.records);
  assert.ok(records.length > 0);
  for (const [path, { sha256 }] of records) {
    assert.ok(repositoryFileExists(path), path);
    assert.equal(createHash("sha256").update(readRepositoryFile(path)).digest("hex"), sha256, path);
  }
});

test("a batch read returns the bytes of each single read, and refuses an absent path", () => {
  const paths = Object.keys(lock.legacyRust.records).slice(0, 5);
  const files = readArchivedFiles(paths);
  assert.deepEqual([...files.keys()], paths);
  for (const path of paths) assert.deepEqual(files.get(path), readRepositoryFile(path), path);
  assert.throws(() => readArchivedFiles([paths[0], "crates/absent.rs"]), /is not in legacy/);
});

test("a path the archive does not have is reported, and other paths are read from the tree", () => {
  assert.equal(repositoryFileExists("crates/absent.rs"), false);
  assert.throws(() => readRepositoryFile("crates/absent.rs"), /is not in legacy\/rust-v0/);
  assert.equal(repositoryFileExists("spec/absent.json"), false);
  assert.deepEqual(
    readRepositoryFile(LOCK),
    readFileSync(new URL(`../../${LOCK}`, import.meta.url)),
  );
});
