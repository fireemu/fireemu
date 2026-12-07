// The judge of the `xsvc` family: what each Firestore call of plan-xsvc.mjs did, read from the
// classes the row judge already gave from recorded shapes (`allow` is a 200, `deny` the recorded
// 403). Anything else is unread. A program whose ruleset was refused (at create, at release, or by
// a local setRules) in every recording is `refused`: that is an answer, and it is never read as an
// evaluation error.

import { GROUPS, PROGRAM_IDS } from "./plan-xsvc.mjs";

const READ = new Set(["allow", "deny"]);
const REFUSAL = /^(ruleset refused at create|release refused|setRules answered )/;

/**
 * The outcome of one trio in one agreed reading.
 *   true / false    x evaluated to that value (its negation says the opposite)
 *   error           x and its negation both denied: the call does not evaluate
 *   controls-failed `x || true` denied: the program's rules were not in force
 *   contradictory   x and its negation both allowed
 *   unread          a class other than allow/deny
 */
export function trioOutcome({ x, not, orTrue }) {
  if (![x, not, orTrue].every((c) => READ.has(c))) return "unread";
  if (orTrue === "deny") return "controls-failed";
  if (x === "allow") return not === "deny" ? "true" : "contradictory";
  return not === "allow" ? "false" : "error";
}

/**
 * @param {Array<{recording: number, id: string, class: string, why?: string}>} rows rows of a run
 * @param {object} plan the xsvc plan
 * @param {{recordings?: number}} [options]
 */
export function readXsvc(rows, plan, { recordings = 2 } = {}) {
  const known = new Set(plan.rows.map((row) => row.id));
  const answers = new Map();
  for (const row of rows) if (known.has(row.id)) answers.set(`${row.recording}/${row.id}`, row);
  const numbers = Array.from({ length: recordings }, (_, i) => i + 1);
  const classOf = (recording, id) => answers.get(`${recording}/${id}`)?.class ?? "missing";

  const programs = {};
  for (const program of PROGRAM_IDS) {
    const ids = plan.rows.filter((row) => row.program === program).map((row) => row.id);
    const refusedIn = numbers.map((n) =>
      ids.every((id) => {
        const answer = answers.get(`${n}/${id}`);
        return answer?.class === "not-evaluated" && REFUSAL.test(answer.why ?? "");
      }),
    );
    let state;
    if (refusedIn.every(Boolean)) state = "refused";
    else if (refusedIn.some(Boolean)) state = "disagree";
    else {
      const control = `${program}-ctl-false`;
      const classes = numbers.map((n) => classOf(n, control));
      state = classes.includes("allow") ? "controls-failed" : "evaluated";
    }
    programs[program] = state;
  }

  const outcomes = {};
  for (const group of GROUPS) {
    const state = programs[group.program];
    if (state !== "evaluated") {
      outcomes[group.id] = state;
      continue;
    }
    const per = numbers.map((n) =>
      trioOutcome({
        x: classOf(n, group.id),
        not: classOf(n, `${group.id}-not`),
        orTrue: classOf(n, `${group.id}-or-true`),
      }),
    );
    if (per.includes("unread")) outcomes[group.id] = "unread";
    else if (new Set(per).size > 1) outcomes[group.id] = "disagree";
    else outcomes[group.id] = per[0];
  }

  const complete = Object.values(outcomes).every((o) => !["unread", "disagree"].includes(o));
  return { programs, outcomes, complete };
}

/** One line per call and per program, one column per run. */
export function renderXsvc(runs) {
  const lines = [["call", ...runs.map((run) => run.label)].join("\t")];
  for (const program of PROGRAM_IDS)
    lines.push(
      [`program ${program}`, ...runs.map((run) => run.reading.programs[program])].join("\t"),
    );
  for (const group of GROUPS)
    lines.push([group.id, ...runs.map((run) => run.reading.outcomes[group.id])].join("\t"));
  return lines.join("\n");
}
