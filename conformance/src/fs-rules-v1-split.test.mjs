// The FS-RULES split corpus (string.split(), regular-expression flags and quoting, patterns that do
// not compile, firestore.get() in a Firestore ruleset): its shape, the exact rule text that reaches
// production, the recorder over the fake production, and the report against the measured tables.
// No network.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { createContext, SANDBOX_PROJECT } from "./fs-rules/harness.mjs";
import {
  corpusDigest,
  REQUEST_CAP,
  PRINCIPALS,
  rulesetSource,
  SPLIT_PROGRAMS,
  SPLIT_RULESET_IDS,
  UNICODE_PROGRAMS,
  validateCorpus,
} from "./fs-rules-v1/corpus.mjs";
import {
  ceilings,
  corpusFor,
  fixtureText,
  selectPrograms,
  TASK_ID_SPLIT,
  TASK_ID_UNICODE,
  taskIdFor,
} from "./fs-rules-v1/judge.mjs";
import { shapesReportLine } from "./fs-rules-v1/shapes.mjs";
import { runCorpus } from "./fs-rules-v1/session.mjs";
import { EMULATOR, OFFICIAL, splitReport, STRICT } from "./fs-rules-v1/split.mjs";
import { createClock, createWorld } from "./fs-rules-v1/test-world.mjs";

const PRODUCTION = {
  kind: "production",
  adminToken: "ya29.owner-test-token",
  apiKey: "AIzaSplitTestKeyNotReal",
  quotaProject: SANDBOX_PROJECT,
  projectNumber: "555500000005",
};

async function record({ scenario, programs = SPLIT_PROGRAMS } = {}) {
  const { world, fetchImpl, grpc } = createWorld(scenario);
  const sent = [];
  const wrapped = async (url, init = {}) => {
    if (typeof init.body === "string") sent.push({ url: String(url), text: init.body });
    return fetchImpl(url, init);
  };
  const clock = createClock();
  const ctx = createContext({ run: "1790000000400", startedMs: clock.now(), target: PRODUCTION });
  const out = await runCorpus(
    { programs, principals: PRINCIPALS },
    ctx,
    { fetchImpl: wrapped, grpc, sleep: clock.sleep, now: clock.now },
    ceilings(programs),
  );
  return { out, world, sent };
}

const rowsOf = (program) => program.steps.filter((step) => !step.publish);
const program = (suffix) => SPLIT_PROGRAMS.find((p) => p.id === `fs-rules-v1/split/${suffix}`);
const ids = (suffix) => rowsOf(program(suffix)).map((s) => s.id);
const NAMES = ["strings", "dynamic", "replace-literal", "split-literal", "service"];
const FIRE = "\u{1f525}";
const E_ACUTE = "\u00e9";
/** The condition of the rule on `collection` in `ruleset`. */
function condition(ruleset, collection) {
  const lines = rulesetSource(ruleset).split("\n");
  const at = lines.indexOf(`    match /${collection}/{id} {`);
  assert.notEqual(at, -1, collection);
  return /^ {6}allow get: if (.*);$/.exec(lines[at + 1])[1];
}

// ---- the corpus -----------------------------------------------------------------------------

test("the corpus is five programs of 68 get rows, valid and under the cap", () => {
  assert.deepEqual(
    SPLIT_PROGRAMS.map((p) => p.id),
    NAMES.map((name) => `fs-rules-v1/split/${name}`),
  );
  assert.deepEqual(
    SPLIT_PROGRAMS.map((p) => rowsOf(p).length),
    [41, 11, 4, 4, 8],
  );
  validateCorpus(SPLIT_PROGRAMS);
  assert.ok(68 <= REQUEST_CAP);
  for (const p of SPLIT_PROGRAMS) {
    assert.deepEqual(p.steps[0], { id: "publishes", publish: true }, p.id);
    assert.equal(p.ruleset, `split-${p.id.split("/").at(-1)}`);
    for (const s of rowsOf(p)) {
      assert.deepEqual(Object.keys(s).toSorted(), ["as", "doc", "id", "rpc"], `${p.id}#${s.id}`);
      assert.equal(s.as, "none");
      assert.equal(s.rpc, "get");
      assert.match(s.doc, new RegExp(`^fsr9-r[sdrlf]-${s.id}/x$`));
    }
  }
});

test("every program starts with a true and a false control, and holds exactly these rows", () => {
  for (const name of NAMES) assert.deepEqual(ids(name).slice(0, 2), ["ctl-true", "ctl-false"]);
  assert.deepEqual(ids("dynamic").slice(2), [
    "bad-matches",
    "bad-matches-not",
    "bad-matches-or-true",
    "bad-replace",
    "bad-replace-or-true",
    "bad-split",
    "bad-split-or-true",
    "good-replace",
    "good-split",
  ]);
  assert.deepEqual(ids("replace-literal").slice(2), ["bad-replace", "bad-replace-or-true"]);
  assert.deepEqual(ids("split-literal").slice(2), ["bad-split", "bad-split-or-true"]);
  assert.deepEqual(ids("service").slice(2), [
    "service-get",
    "service-get-or-true",
    "service-exists",
    "service-exists-not",
    "service-exists-or-true",
    "service-unreached",
  ]);
  assert.deepEqual(
    ids("strings").filter((id) => id.startsWith("sup-")),
    [
      "sup-units",
      "sup-chars",
      "sup-five",
      "sup-any",
      "sup-star-units",
      "sup-star-chars",
      "sup-star-five",
      "sup-star-any",
    ],
  );
});

test("the rule text is exactly these expressions: one backslash before n, two before Q and E, code points as written", () => {
  const strings = (id) => condition("split-strings", `fsr9-rs-${id}`);
  assert.equal(strings("ctl-true"), '"a,b".split(",") == ["a", "b"]');
  assert.equal(strings("trail-dropped"), '"a,b,,".split(",") == ["a", "b"]');
  assert.equal(strings("all-empty-one"), '",,".split(",") == [""]');
  assert.equal(strings("lead-kept"), '",a".split(",") == ["", "a"]');
  assert.equal(strings("empty-match"), '"abc".split("") == ["", "a", "b", "c"]');
  assert.equal(strings("star-match"), '"abc".split("x*") == ["", "a", "b", "c"]');
  assert.equal(strings("regex-sep"), '"a1b22c".split("[0-9]+") == ["a", "b", "c"]');
  assert.equal(strings("sup-five"), `"${E_ACUTE}${FIRE}x".split("").size() == 5`);
  assert.equal(strings("sup-any"), `"${E_ACUTE}${FIRE}x".split("").size() > 0`);
  assert.equal(strings("sup-star-units"), `"a${FIRE}b".split(",*").size() == 4`);
  assert.equal(strings("flag-i-scoped"), '"aBc".matches("a(?i:b)c")');
  assert.equal(strings("flag-s"), '"a\\nb".matches("(?s)a.b")');
  assert.equal(strings("flag-s-off"), '"a\\nb".matches("a.b")');
  assert.equal(strings("newline-size"), '"a\\nb".size() == 3');
  assert.equal(strings("quote-literal"), '"a.c".matches("\\\\Qa.c\\\\E")');
  assert.equal(strings("split-quote"), '"a.b".split("\\\\Q.\\\\E").size() == 2');
  const data = "get(/databases/$(database)/documents/fsr9-rd-data/d1).data";
  assert.equal(condition("split-dynamic", "fsr9-rd-bad-matches"), `"abc".matches(${data}.bad)`);
  assert.equal(
    condition("split-dynamic", "fsr9-rd-bad-split-or-true"),
    `"abc".split(${data}.bad).size() > 0 || true`,
  );
  assert.equal(
    condition("split-replace-literal", "fsr9-rr-bad-replace"),
    '"abc".replace("(", "x") == "abc"',
  );
  assert.equal(
    condition("split-split-literal", "fsr9-rl-bad-split-or-true"),
    '"abc".split("(").size() > 0 || true',
  );
  const path = "/databases/(default)/documents/fsr9-rf-data/d1";
  assert.equal(
    condition("split-service", "fsr9-rf-service-get"),
    `firestore.get(${path}).data.a == 1`,
  );
  assert.equal(
    condition("split-service", "fsr9-rf-service-unreached"),
    `true || firestore.exists(${path})`,
  );
});

test("an invalid literal pattern stands alone with its controls, so a refused ruleset takes no other row", () => {
  const bad = SPLIT_RULESET_IDS.filter(
    (id) => rulesetSource(id).includes('("(")') || rulesetSource(id).includes('("(", '),
  );
  assert.deepEqual(bad, ["split-replace-literal", "split-split-literal"]);
  assert.ok(!rulesetSource("split-strings").includes("firestore."));
  assert.ok(!rulesetSource("split-dynamic").includes('"("'));
  assert.deepEqual(
    SPLIT_RULESET_IDS.filter((id) => rulesetSource(id).includes("firestore.")),
    ["split-service"],
  );
});

test("the seed stores the patterns and the document the service rows name", () => {
  assert.deepEqual(program("dynamic").seed, [
    {
      doc: "fsr9-rd-data/d1",
      fields: {
        good: { stringValue: "a.c" },
        bad: { stringValue: "(" },
        sep: { stringValue: "b" },
      },
    },
  ]);
  assert.deepEqual(program("service").seed, [
    { doc: "fsr9-rf-data/d1", fields: { a: { integerValue: "1" } } },
  ]);
  for (const name of ["strings", "replace-literal", "split-literal"])
    assert.deepEqual(program(name).seed, []);
});

test("the split section of the corpus file is ASCII, every ruleset is version 2 with balanced braces, and nothing names a sandbox", () => {
  const file = readFileSync(new URL("./fs-rules-v1/corpus.mjs", import.meta.url), "utf8");
  const section = file.slice(file.indexOf("// ---- FS-RULES: split and regular expressions"));
  assert.ok(section.length > 1000);
  assert.ok([...section].every((c) => c.codePointAt(0) < 0x80));
  for (const p of SPLIT_PROGRAMS) {
    const source = rulesetSource(p.ruleset);
    assert.ok(source.startsWith("rules_version = '2';\n"), p.ruleset);
    assert.equal(source.split("{").length, source.split("}").length, `${p.ruleset}: braces`);
    for (const s of rowsOf(p))
      assert.ok(source.includes(`match /${s.doc.split("/")[0]}/{id} {`), `${p.id}#${s.id}`);
  }
  const text = JSON.stringify(SPLIT_PROGRAMS) + SPLIT_RULESET_IDS.map(rulesetSource).join("\n");
  assert.ok(!text.includes(SANDBOX_PROJECT));
  assert.ok(!/@[\w-]+\./.test(text));
  assert.ok(!/\/Users\/|\/home\//.test(text));
  // A project number, not the hexadecimal digest in a marker label.
  assert.ok(!/(?<![0-9a-f])\d{9,}(?![0-9a-f])/.test(text));
});

test("the earlier families keep their digests, and FS3_CORPUS=split picks this one under its own ledger task", () => {
  assert.equal(new Set(SPLIT_PROGRAMS.map((p) => corpusDigest([p]))).size, 5);
  assert.equal(
    corpusDigest(UNICODE_PROGRAMS),
    "ad038da63a4e703fc90ebba7e3eefe8ab98dc274563f5ccb43b011df7d2e96a5",
  );
  assert.equal(corpusFor({ FS3_CORPUS: "split" }), SPLIT_PROGRAMS);
  assert.equal(selectPrograms(undefined, { FS3_CORPUS: "split" }).length, 5);
  assert.equal(
    selectPrograms(undefined, { FS3_CORPUS: "split", FS3_PROGRAMS: "fs-rules-v1/split/service" })
      .length,
    1,
  );
  assert.equal(TASK_ID_SPLIT, "FS-RULES-SPLIT");
  assert.notEqual(TASK_ID_SPLIT, TASK_ID_UNICODE);
  assert.equal(taskIdFor(SPLIT_PROGRAMS), TASK_ID_SPLIT);
  assert.throws(() => taskIdFor([...UNICODE_PROGRAMS, ...SPLIT_PROGRAMS]), /mixes/);
  assert.throws(() => corpusFor({ FS3_CORPUS: "split2" }), /FS3_CORPUS must be .*unicode or split/);
});

// ---- the recorder over the fake production --------------------------------------------------

test("a recording leaves the sandbox as it found it, with the request counts the packet states", async () => {
  const { out, world } = await record();
  assert.equal(out.closureReady, true);
  assert.deepEqual(out.cleanupErrors, []);
  assert.deepEqual(out.failures, []);
  assert.deepEqual(out.unknowns, []);
  assert.equal(out.requests, 68);
  assert.equal(out.harnessRequests, 848);
  assert.equal(out.publications.length, 5);
  assert.equal(world.releases.size, 0);
  assert.equal(world.rulesets.size, 0);
  assert.equal(world.documents.size, 0);
  assert.equal(world.accounts.size, 0);
  for (const p of SPLIT_PROGRAMS) {
    assert.deepEqual(out.results[p.id].steps.publishes, { compiled: true }, p.id);
    for (const s of rowsOf(p))
      assert.deepEqual(
        Object.keys(out.results[p.id].steps[s.id]).toSorted(),
        ["body", "status"],
        `${p.id}#${s.id}`,
      );
  }
});

test("the ruleset and the seed reach production as written", async () => {
  const { sent } = await record();
  const sources = sent
    .filter((r) => r.url.includes("/rulesets"))
    .map((r) => JSON.parse(r.text).source.files[0].content);
  assert.deepEqual(
    sources,
    SPLIT_PROGRAMS.map((p) => rulesetSource(p.ruleset)),
  );
  assert.ok(sources[0].includes(`"${E_ACUTE}${FIRE}x".split("")`));
  assert.ok(sources[0].includes('"a\\nb".matches("(?s)a.b")'));
  assert.ok(sources[0].includes('matches("\\\\Qa.c\\\\E")'));
  const seeded = sent.filter((r) => r.url.endsWith(":commit") && r.text.includes('"bad"'));
  assert.ok(seeded.length >= 1);
  assert.ok(seeded[0].text.includes('"bad":{"stringValue":"("}'));
});

test("a ruleset production refuses takes its own rows with it and no other program's", async () => {
  const { out } = await record({
    scenario: { refuseSource: (source) => source.includes('.split("(")') },
  });
  const refused = out.results["fs-rules-v1/split/split-literal"].steps;
  assert.deepEqual(refused.publishes, { compiled: false });
  assert.deepEqual(refused["ctl-true"], {
    status: -1,
    unresolved: "ruleset split-split-literal did not compile",
  });
  for (const name of NAMES.filter((n) => n !== "split-literal"))
    assert.equal(out.results[`fs-rules-v1/split/${name}`].steps.publishes.compiled, true);
  assert.equal(out.closureReady, true);
});

// ---- the measured tables and the report -------------------------------------------------------

const ALL_ROWS = SPLIT_PROGRAMS.flatMap((p) =>
  p.steps.map((s) => `${p.id.split("/").at(-1)}#${s.id}`),
);

test("the three measured tables cover every row with an answer", () => {
  for (const table of [OFFICIAL, STRICT, EMULATOR]) {
    assert.deepEqual(Object.keys(table), ALL_ROWS);
    for (const [row, answer] of Object.entries(table))
      assert.ok(
        ["allowed", "denied", "compiled", "refused", "not-evaluated"].includes(answer),
        `${row}: ${answer}`,
      );
  }
});

test("the emulator profile answers as the official emulator, and the strict profile differs only before a supplementary character", () => {
  assert.deepEqual(EMULATOR, OFFICIAL);
  const differing = ALL_ROWS.filter((row) => STRICT[row] !== OFFICIAL[row]);
  assert.deepEqual(differing, [
    "strings#sup-five",
    "strings#sup-any",
    "strings#sup-star-five",
    "strings#sup-star-any",
  ]);
  for (const row of differing) {
    assert.equal(OFFICIAL[row], "allowed");
    assert.equal(STRICT[row], "denied");
  }
});

test("the controls and the twins behave as named in the official table", () => {
  for (const name of NAMES.filter((n) => n !== "split-literal")) {
    assert.equal(OFFICIAL[`${name}#ctl-true`], "allowed");
    assert.equal(OFFICIAL[`${name}#ctl-false`], "denied");
  }
  assert.equal(OFFICIAL["split-literal#publishes"], "refused");
  for (const id of ids("split-literal"))
    assert.equal(OFFICIAL[`split-literal#${id}`], "not-evaluated");
  // A pattern that does not compile is an evaluation error: denied alone, absorbed by `|| true`.
  for (const fn of ["matches", "replace", "split"]) {
    assert.equal(OFFICIAL[`dynamic#bad-${fn}`], "denied");
    assert.equal(OFFICIAL[`dynamic#bad-${fn}-or-true`], "allowed");
  }
  assert.equal(OFFICIAL["replace-literal#publishes"], "compiled");
  assert.equal(OFFICIAL["replace-literal#bad-replace-or-true"], "allowed");
  assert.equal(OFFICIAL["service#service-get"], "denied");
  assert.equal(OFFICIAL["service#service-get-or-true"], "allowed");
  // Exactly one of each set of size probes is true.
  for (const set of [
    ["trail-dropped", "trail-kept"],
    ["all-empty-one", "all-empty-none", "all-empty-three"],
    ["lead-kept", "lead-dropped"],
    ["empty-input-one", "empty-input-none"],
    ["empty-match-whole", "empty-match-three", "empty-match-four"],
    ["sup-units", "sup-chars", "sup-five"],
    ["sup-star-units", "sup-star-chars", "sup-star-five"],
  ])
    assert.equal(set.filter((id) => OFFICIAL[`strings#${id}`] === "allowed").length, 1, set[0]);
});

const ALLOWED = {
  status: 404,
  body: { error: { code: 404, message: 'Document "x" not found.', status: "NOT_FOUND" } },
};
const DENIED = {
  status: 403,
  body: {
    error: {
      code: 403,
      message: "Missing or insufficient permissions.",
      status: "PERMISSION_DENIED",
    },
  },
};

test("the report compares each recorded answer with the official emulator and with the strict profile", () => {
  const fixture = {
    programs: {
      "fs-rules-v1/split/strings": {
        steps: {
          publishes: { compiled: true },
          "ctl-true": ALLOWED,
          "sup-any": ALLOWED,
          "sup-five": DENIED,
        },
      },
    },
  };
  const rows = Object.fromEntries(splitReport(fixture).map((r) => [r.row, r]));
  assert.equal(rows["strings#publishes"].verdict, "agrees");
  assert.equal(rows["strings#ctl-true"].verdict, "agrees");
  assert.equal(rows["strings#sup-any"].verdict, "agrees");
  assert.equal(rows["strings#sup-any"].fixesVerdict, "differs");
  assert.equal(rows["strings#sup-five"].verdict, "differs");
  assert.equal(rows["strings#sup-five"].fixesVerdict, "agrees");
  assert.equal(rows["strings#ctl-false"].answer, "missing");
  assert.match(
    shapesReportLine(rows["strings#sup-any"]),
    /^agrees {9}differs {8}strings#sup-any +allowed \(official: allowed, fixes: denied\)$/,
  );
});

test("only bare recorded answers count, and a row one recording lacks is unknown", async () => {
  const withKey = { ...ALLOWED, publication: "unsettled" };
  const fixture = {
    programs: {
      "fs-rules-v1/split/strings": {
        steps: {
          publishes: { compiled: true },
          "ctl-true": withKey,
          "ctl-false": { transport: "ECONNRESET" },
          "trail-dropped": { status: 500, body: {} },
        },
      },
    },
  };
  const rows = Object.fromEntries(splitReport(fixture).map((r) => [r.row, r]));
  for (const id of ["ctl-true", "ctl-false", "trail-dropped"])
    assert.equal(rows[`strings#${id}`].answer, "unknown", id);
  const { out } = await record();
  const partial = structuredClone(out);
  delete partial.results["fs-rules-v1/split/service"].steps["service-get"];
  const merged = JSON.parse(
    fixtureText({
      programs: SPLIT_PROGRAMS,
      recordings: [out, partial],
      meta: { harness: "h", startedAt: "t", sha: "s" },
      existing: {
        version: 1,
        recordedAgainst: {},
        programs: { "fs-rules-v1/unicode/units": { keep: true } },
      },
    }),
  );
  assert.deepEqual(merged.programs["fs-rules-v1/unicode/units"], { keep: true });
  assert.equal(Object.keys(merged.programs).length, 6);
  const report = Object.fromEntries(splitReport(merged).map((r) => [r.row, r]));
  assert.equal(report["service#service-get"].answer, "unknown");
  assert.ok(["allowed", "denied"].includes(report["service#service-exists"].answer));
});
