// A `__name__` filter whose operand is an array, under the operators that take one value.
// Production refuses a non-key operand of a scalar operator with `__key__ filter value must be a
// Key` (fs-query-index/filter-validation/paths-and-names); an array of references under those
// operators had no recorded answer. Each row is one REST runQuery over the three seeded documents.
// The controls are the same filters with a single reference, and the array operators with the
// same arrays.

import { arr, asc, f, from, int, query, ref, viaGrpc } from "../fs-query-index/values.mjs";

export const LANE_ID = "fs-query-name-operand";

const COLLECTION = "qna";
const SCALAR_OPERATORS = {
  eq: "EQUAL",
  ne: "NOT_EQUAL",
  lt: "LESS_THAN",
  le: "LESS_THAN_OR_EQUAL",
  gt: "GREATER_THAN",
  ge: "GREATER_THAN_OR_EQUAL",
};
const D2 = ref(`${COLLECTION}/d2`);

/** The array operands: one reference, two, none, a non-reference, and a nested array. */
const ARRAYS = {
  "one-ref": arr(D2),
  "two-refs": arr(ref(`${COLLECTION}/d1`), D2),
  empty: arr(),
  "one-int": arr(int(1)),
  nested: arr(arr(D2)),
};

const on = (id, where, extra = {}) =>
  query(id, { from: from(COLLECTION), where, orderBy: [asc("__name__")], ...extra });

const scalarRows = Object.entries(SCALAR_OPERATORS).flatMap(([slug, op]) => [
  on(`${slug}-ref`, f("__name__", op, D2)),
  ...Object.entries(ARRAYS).map(([shape, value]) =>
    on(`${slug}-${shape}`, f("__name__", op, value)),
  ),
]);

const arrayOperatorRows = [
  ["in", "IN"],
  ["not-in", "NOT_IN"],
  ["contains", "ARRAY_CONTAINS"],
  ["contains-any", "ARRAY_CONTAINS_ANY"],
].flatMap(([slug, op]) => [
  on(`${slug}-one-ref`, f("__name__", op, ARRAYS["one-ref"])),
  on(`${slug}-two-refs`, f("__name__", op, ARRAYS["two-refs"])),
]);

const eqOneRef = on("eq-one-ref", f("__name__", "EQUAL", ARRAYS["one-ref"]));
const ltOneRef = on("lt-one-ref", f("__name__", "LESS_THAN", ARRAYS["one-ref"]));

export const PROGRAMS = [
  {
    id: `${LANE_ID}/name/array-operand`,
    seed: [1, 2, 3].map((n) => [`${COLLECTION}/d${n}`, { n: int(n) }]),
    steps: [
      ...scalarRows,
      ...arrayOperatorRows,
      // The same two shapes without the explicit order, and over gRPC.
      query("eq-one-ref-unordered", {
        from: from(COLLECTION),
        where: f("__name__", "EQUAL", ARRAYS["one-ref"]),
      }),
      query("lt-one-ref-unordered", {
        from: from(COLLECTION),
        where: f("__name__", "LESS_THAN", ARRAYS["one-ref"]),
      }),
      viaGrpc(eqOneRef),
      viaGrpc(ltOneRef),
    ],
  },
];
