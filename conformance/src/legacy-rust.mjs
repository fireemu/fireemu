// The archived Rust implementation the closure records cite. Its sources are read from the commit
// the closure lock names (branch legacy/rust-v0), never from the working tree, so a closure test
// gives the same answer whether or not crates/ is still there. Reads git objects only.
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const ROOT = fileURLToPath(new URL("../../", import.meta.url));
const LOCK = "spec/compatibility/closure/record-digests.json";
const { ref, commit, prefixes } = JSON.parse(readFileSync(`${ROOT}${LOCK}`, "utf8")).legacyRust;

const git = (...args) => {
  const result = spawnSync("git", ["-C", ROOT, ...args], { maxBuffer: 64 * 1024 * 1024 });
  if (result.error) throw result.error;
  return result;
};

const isLegacy = (path) => prefixes.some((prefix) => path.startsWith(prefix));

function requireArchive() {
  if (git("cat-file", "-e", `${commit}^{commit}`).status !== 0)
    throw new Error(`the archived Rust implementation is not fetched: git fetch origin ${ref}`);
}

/** Whether the repository file exists, for an archived path at the archived commit. */
export function repositoryFileExists(path) {
  if (!isLegacy(path)) return existsSync(`${ROOT}${path}`);
  requireArchive();
  return git("cat-file", "-e", `${commit}:${path}`).status === 0;
}

/** The bytes of a repository file, for an archived path at the archived commit. */
export function readRepositoryFile(path) {
  if (!isLegacy(path)) return readFileSync(`${ROOT}${path}`);
  requireArchive();
  const { status, stdout } = git("cat-file", "blob", `${commit}:${path}`);
  if (status !== 0) throw new Error(`${path} is not in ${ref} at ${commit}`);
  return stdout;
}
