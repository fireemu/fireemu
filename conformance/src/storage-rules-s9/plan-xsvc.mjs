// Family `xsvc` of the Storage Rules observation: what production does with the Firestore calls of
// a Storage ruleset. `firestore.exists()` and `firestore.get()` under rules_version 2 and under
// rules_version 1 (a ruleset with no `rules_version` line), and the bare `exists()`, `get()`,
// `existsAfter()` and `getAfter()` of Firestore Rules in a Storage ruleset.
//
// Each program is one ruleset, released on its own, so that a ruleset the Rules compiler refuses
// (the answer for that program) costs only its own rows. A row is a Firebase v0 metadata GET of its
// own object: 200 means the rule allowed, 403 that it denied. A rule that errors also denies, so
// every call has a trio:
//   x        the call itself (`firestore.exists(D)`, or `firestore.get(D) == null`)
//   not      `!(x)`: allows only when x evaluated to false; an error denies both x and not
//   or-true  `x || true`: allows when x is false and when it errors, so it is the in-force control
// and every program has a `false` control that must deny.
//
// D is a Firestore document of the project's `(default)` database that nobody writes: a collection
// of this family and a document id made of the recording prefix. A working call reads it as absent.

import { buildPlan } from "./plan.mjs";

export const PROGRAM_IDS = ["v2", "v1", "bare"];

/** The absent Firestore document a recording's rules read (one per recording). */
export const absentDocument = (P) =>
  `/databases/(default)/documents/storage-rules-xsvc/${P.replaceAll("/", "-")}`;

const exists = (fn) => (P) => `${fn}(${absentDocument(P)})`;
const getNull = (fn) => (P) => `${fn}(${absentDocument(P)}) == null`;

/** The calls: one trio of rows each. */
export const GROUPS = [
  { id: "v2-exists", program: "v2", expression: exists("firestore.exists") },
  { id: "v2-get-null", program: "v2", expression: getNull("firestore.get") },
  { id: "v1-exists", program: "v1", expression: exists("firestore.exists") },
  { id: "v1-get-null", program: "v1", expression: getNull("firestore.get") },
  { id: "bare-exists", program: "bare", expression: exists("exists") },
  { id: "bare-get-null", program: "bare", expression: getNull("get") },
  { id: "bare-existsafter", program: "bare", expression: exists("existsAfter") },
  { id: "bare-getafter-null", program: "bare", expression: getNull("getAfter") },
];

const control = (program) => ({
  id: `${program}-ctl-false`,
  program,
  group: "ctl",
  role: "control",
  control: true,
  condition: () => "false",
});

const trio = (group) =>
  [
    { suffix: "", role: "x", condition: (P) => group.expression(P) },
    { suffix: "-not", role: "not", condition: (P) => `!(${group.expression(P)})` },
    { suffix: "-or-true", role: "or-true", condition: (P) => `${group.expression(P)} || true` },
  ].map(({ suffix, role, condition }) => ({
    id: `${group.id}${suffix}`,
    program: group.program,
    group: group.id,
    role,
    control: false,
    condition,
  }));

/** The rows, program by program: the false control first, then one trio per call. */
export const XSVC_ROWS = PROGRAM_IDS.flatMap((program) => [
  control(program),
  ...GROUPS.filter((group) => group.program === program).flatMap(trio),
]);

const VERSION_LINE = { v2: "rules_version = '2';\n", v1: "", bare: "rules_version = '2';\n" };
const MARKERS = { v2: "a", v1: "b", bare: "c" };
const MARKER_IDS = { v2: "mkA", v1: "mkB", bare: "mkC" };

const allow = (path, condition) =>
  `    match /${path} {\n      allow read: if ${condition};\n    }\n`;

/** The ruleset of one program for a recording: its marker, then one rule per row of the program. */
export function ruleSource(P, program) {
  if (!PROGRAM_IDS.includes(program)) throw new Error(`unknown program ${program}`);
  let body = allow(`${P}/mk/${MARKERS[program]}`, "true");
  for (const row of XSVC_ROWS.filter((r) => r.program === program))
    body += allow(`${P}/${row.id}/x`, row.condition(P));
  return `${VERSION_LINE[program]}service firebase.storage {\n  match /b/{bucket}/o {\n${body}  }\n}\n`;
}

const objects = {
  mkA: { name: (P) => `${P}/mk/a`, body: "a" },
  mkB: { name: (P) => `${P}/mk/b`, body: "b" },
  mkC: { name: (P) => `${P}/mk/c`, body: "c" },
};
for (const row of XSVC_ROWS) objects[row.id] = { name: (P) => `${P}/${row.id}/x`, body: row.id };

export const XSVC_PLAN = buildPlan({
  id: "xsvc",
  taskId: "STORAGE-RULES-XSVC",
  prefixRoot: "storage-rules-xsvc",
  estimatedUsd: 0.05,
  localBucket: "demo-storage-xsvc.appspot.com",
  objects,
  programs: PROGRAM_IDS.map((id) => ({
    id,
    marker: MARKER_IDS[id],
    objects: [MARKER_IDS[id], ...XSVC_ROWS.filter((r) => r.program === id).map((r) => r.id)],
    source: (P) => ruleSource(P, id),
  })),
  loadOnly: [],
  rows: XSVC_ROWS.map((row) => ({
    program: row.program,
    id: row.id,
    op: "meta",
    object: row.id,
    // A planning note only (the documented answer for rules_version 2); never a verdict.
    plan: row.control ? "deny" : "unknown",
    group: row.group,
    role: row.role,
    control: row.control,
  })),
});
