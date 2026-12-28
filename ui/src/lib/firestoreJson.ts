import { err, ok, type Result } from "neverthrow";
import { parseField, type FsValue } from "./firestoreValue";

const INT64_MIN = -9223372036854775808n;
const INT64_MAX = 9223372036854775807n;
const MAX_JSON_DEPTH = 128;
const INT_LITERAL_RE = /^-?(?:0|[1-9]\d*)$/;
const RAW_INT = Symbol("rawInt");

type RawIntToken = { readonly [RAW_INT]: string };

const isRawInt = (value: unknown): value is RawIntToken =>
  typeof value === "object" && value !== null && RAW_INT in value;

const isPlainObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value) && !isRawInt(value);

const plainDeepEqual = (a: unknown, b: unknown): boolean => {
  // JSON.stringify serializes both signed zeros as 0. Keep the original wire value.
  if (a === b) return true;
  if (Array.isArray(a) && Array.isArray(b)) {
    return a.length === b.length && a.every((v, i) => plainDeepEqual(v, b[i]));
  }
  if (isPlainObject(a) && isPlainObject(b)) {
    const ka = Object.keys(a);
    const kb = Object.keys(b);
    return (
      ka.length === kb.length && ka.every((k) => Object.hasOwn(b, k) && plainDeepEqual(a[k], b[k]))
    );
  }
  return false;
};

/**
 * Parse a JSON string that has already passed `JSON.parse`, preserving exact `BigInt` values for
 * integer literals outside JS `Number.isSafeInteger` so int64 IDs are never silently rounded.
 */
const parseJsonWithExactInts = (raw: string): Result<unknown, string> => {
  let i = 0;
  const len = raw.length;
  const skipWs = () => {
    while (i < len && (raw[i] === " " || raw[i] === "\t" || raw[i] === "\n" || raw[i] === "\r")) {
      i++;
    }
  };
  const parseString = (): string => {
    const start = i;
    i++; // opening '"'
    while (i < len) {
      if (raw[i] === "\\") {
        i += 2;
      } else if (raw[i] === '"') {
        i++;
        break;
      } else {
        i++;
      }
    }
    return JSON.parse(raw.slice(start, i)) as string;
  };
  const parseValue = (depth: number): Result<unknown, string> => {
    if (depth > MAX_JSON_DEPTH) {
      return err(`JSON nesting exceeds maximum supported depth (${MAX_JSON_DEPTH}).`);
    }
    skipWs();
    const ch = raw[i];
    if (ch === '"') return ok(parseString());
    if (ch === "{") {
      i++;
      skipWs();
      const obj: Record<string, unknown> = {};
      if (raw[i] === "}") {
        i++;
        return ok(obj);
      }
      while (i < len) {
        skipWs();
        const key = parseString();
        skipWs();
        i++; // ':'
        const val = parseValue(depth + 1);
        if (val.isErr()) return val;
        Object.defineProperty(obj, key, {
          value: val.value,
          enumerable: true,
          writable: true,
          configurable: true,
        });
        skipWs();
        if (raw[i] === ",") {
          i++;
          continue;
        }
        i++; // '}'
        break;
      }
      return ok(obj);
    }
    if (ch === "[") {
      i++;
      skipWs();
      const arr: unknown[] = [];
      if (raw[i] === "]") {
        i++;
        return ok(arr);
      }
      while (i < len) {
        const val = parseValue(depth + 1);
        if (val.isErr()) return val;
        arr.push(val.value);
        skipWs();
        if (raw[i] === ",") {
          i++;
          continue;
        }
        i++; // ']'
        break;
      }
      return ok(arr);
    }
    if (raw.startsWith("true", i)) {
      i += 4;
      return ok(true);
    }
    if (raw.startsWith("false", i)) {
      i += 5;
      return ok(false);
    }
    if (raw.startsWith("null", i)) {
      i += 4;
      return ok(null);
    }
    // Number token
    const start = i;
    while (i < len) {
      const c = raw[i];
      if (c === undefined || ",]} \t\n\r".includes(c)) break;
      i++;
    }
    const token = raw.slice(start, i);
    if (INT_LITERAL_RE.test(token)) {
      const num = Number(token);
      if (Number.isSafeInteger(num)) {
        return ok(num);
      }
      // Defer int64 range check to plainJsonToFsValue so an unedited doubleValue formatted
      // without a decimal point by JSON.stringify (e.g. 9007199254740992 or 1e20) still
      // matches its original doubleValue.
      return ok({ [RAW_INT]: token } satisfies RawIntToken);
    }
    const num = Number(token);
    if (!Number.isFinite(num)) return err("Numbers must be finite.");
    return ok(num);
  };
  return parseValue(0);
};

/** Convert a Firestore REST typed value to plain JSON for readable export or editing. */
export const fsValueToPlain = (value: FsValue): unknown => {
  if ("nullValue" in value) return null;
  if ("booleanValue" in value) return value.booleanValue;
  if ("stringValue" in value) return value.stringValue;
  if ("integerValue" in value) {
    const num = Number(value.integerValue);
    return Number.isSafeInteger(num) ? num : value.integerValue;
  }
  if ("doubleValue" in value) return value.doubleValue;
  if ("timestampValue" in value) return value.timestampValue;
  if ("referenceValue" in value) return value.referenceValue;
  if ("bytesValue" in value) return value.bytesValue;
  if ("geoPointValue" in value) return value.geoPointValue;
  if ("arrayValue" in value) {
    return (value.arrayValue.values ?? []).map(fsValueToPlain);
  }
  if ("mapValue" in value) {
    return fsFieldsToPlainJson(value.mapValue.fields);
  }
  return null;
};

/** Convert a Firestore document's fields map to a plain JSON object. */
export const fsFieldsToPlainJson = (
  fields: Record<string, FsValue> | undefined,
): Record<string, unknown> => {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(fields ?? {})) {
    // A reserved-looking name such as `__proto__` must stay an own property: assignment would
    // set the prototype instead and drop the field, hiding the server's refusal of that name.
    Object.defineProperty(out, key, {
      value: fsValueToPlain(value),
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return out;
};

/** Convert a plain JSON value into a Firestore REST typed value, preserving `original` if unchanged. */
export const plainJsonToFsValue = (
  value: unknown,
  insideArray = false,
  original?: FsValue,
): Result<FsValue, string> => {
  if (original !== undefined && plainDeepEqual(value, fsValueToPlain(original))) {
    return ok(original);
  }
  if (original) {
    if (
      "doubleValue" in original &&
      (typeof value === "number" ||
        isRawInt(value) ||
        value === "NaN" ||
        value === "Infinity" ||
        value === "-Infinity")
    ) {
      return parseField("number", isRawInt(value) ? value[RAW_INT] : String(value), "", "double");
    }
    if (typeof value === "string") {
      if ("timestampValue" in original) return parseField("timestamp", value, "");
      if ("bytesValue" in original) return parseField("bytes", value, "");
      if ("referenceValue" in original)
        return parseField(
          "reference",
          value,
          original.referenceValue.split("/documents/")[0] + "/documents",
        );
    }
    if ("geoPointValue" in original && isPlainObject(value)) {
      if (
        typeof value.latitude !== "number" ||
        typeof value.longitude !== "number" ||
        Object.keys(value).length !== 2
      )
        return err("Expected latitude and longitude.");
      return parseField("geopoint", String(value.latitude) + "," + String(value.longitude), "");
    }
  }
  if (value === null) return ok({ nullValue: null });
  if (typeof value === "boolean") return ok({ booleanValue: value });
  if (isRawInt(value)) {
    const token = value[RAW_INT];
    const bi = BigInt(token);
    if (bi < INT64_MIN || bi > INT64_MAX) {
      return err(
        `Integer ${token} is outside the 64-bit signed integer range; edit it in the typed editor or store it as a string.`,
      );
    }
    return ok({ integerValue: bi.toString() });
  }
  if (typeof value === "string") {
    if (
      original !== undefined &&
      "integerValue" in original &&
      !Number.isSafeInteger(Number(original.integerValue)) &&
      INT_LITERAL_RE.test(value)
    ) {
      const bi = BigInt(value);
      if (bi >= INT64_MIN && bi <= INT64_MAX) {
        return ok({ integerValue: bi.toString() });
      }
    }
    return ok({ stringValue: value });
  }
  if (typeof value === "bigint") {
    if (value < INT64_MIN || value > INT64_MAX) {
      return err(
        `Integer ${value.toString()} is outside the 64-bit signed integer range; edit it in the typed editor or store it as a string.`,
      );
    }
    return ok({ integerValue: value.toString() });
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) return err("Numbers must be finite.");
    return ok(
      Number.isSafeInteger(value) ? { integerValue: String(value) } : { doubleValue: value },
    );
  }
  if (Array.isArray(value)) {
    if (insideArray) return err("Firestore arrays cannot directly contain another array.");
    const origItems =
      original && "arrayValue" in original ? (original.arrayValue.values ?? []) : [];
    const origPlain = origItems.map(fsValueToPlain);
    const usedOrig = new Set<number>();
    const matched: (FsValue | undefined)[] = Array.from({ length: value.length });
    // Pass 1a: exact matches at the same index.
    for (let i = 0; i < value.length; i++) {
      if (i < origItems.length && !usedOrig.has(i) && plainDeepEqual(value[i], origPlain[i])) {
        usedOrig.add(i);
        matched[i] = origItems[i];
      }
    }
    // Pass 1b: exact matches at another index (reordered / shifted).
    for (let i = 0; i < value.length; i++) {
      if (matched[i] !== undefined) continue;
      const found = origPlain.findIndex(
        (candidate, idx) => !usedOrig.has(idx) && plainDeepEqual(value[i], candidate),
      );
      if (found >= 0) {
        usedOrig.add(found);
        matched[i] = origItems[found];
      }
    }
    // Pass 2: unambiguous pairing for modified map elements so unchanged sibling fields
    // (timestamps, references, bytes, etc.) retain their original Firestore types.
    const unmatchedNewMaps: number[] = [];
    for (let i = 0; i < value.length; i++) {
      if (matched[i] === undefined && isPlainObject(value[i])) {
        unmatchedNewMaps.push(i);
      }
    }
    const unmatchedOrigMaps: number[] = [];
    for (let j = 0; j < origItems.length; j++) {
      const origItem = origItems[j];
      if (!usedOrig.has(j) && origItem !== undefined && "mapValue" in origItem) {
        unmatchedOrigMaps.push(j);
      }
    }
    if (unmatchedNewMaps.length === 1 && unmatchedOrigMaps.length === 1) {
      const newIdx = unmatchedNewMaps[0];
      const origIdx = unmatchedOrigMaps[0];
      if (newIdx !== undefined && origIdx !== undefined) {
        usedOrig.add(origIdx);
        matched[newIdx] = origItems[origIdx];
      }
    } else {
      for (const i of unmatchedNewMaps) {
        const origItem = origItems[i];
        if (!usedOrig.has(i) && origItem !== undefined && "mapValue" in origItem) {
          usedOrig.add(i);
          matched[i] = origItem;
        }
      }
    }
    const values: FsValue[] = [];
    for (let i = 0; i < value.length; i++) {
      const prior = matched[i] ?? (usedOrig.has(i) ? undefined : origItems[i]);
      let converted = plainJsonToFsValue(value[i], true, prior);
      // A positional hint can belong to a removed or replaced element.
      if (converted.isErr() && prior && !matched[i]) converted = plainJsonToFsValue(value[i], true);
      if (converted.isErr()) return err(`[${i}]: ${converted.error}`);
      values.push(converted.value);
    }
    return ok({ arrayValue: { values } });
  }
  if (isPlainObject(value)) {
    const origFields =
      original && "mapValue" in original ? (original.mapValue.fields ?? {}) : undefined;
    const fields: Record<string, FsValue> = Object.create(null) as Record<string, FsValue>;
    for (const [k, v] of Object.entries(value)) {
      const origChild = origFields && Object.hasOwn(origFields, k) ? origFields[k] : undefined;
      const converted = plainJsonToFsValue(v, false, origChild);
      if (converted.isErr()) return err(`${k}: ${converted.error}`);
      fields[k] = converted.value;
    }
    return ok({ mapValue: { fields: { ...fields } } });
  }
  return err("Unsupported JSON value.");
};

/** Parse a JSON text string representing a document's top-level fields object into Firestore values. */
export const plainJsonToFsFields = (
  raw: string,
  original?: Record<string, FsValue>,
): Result<Record<string, FsValue>, string> => {
  try {
    JSON.parse(raw);
  } catch (e) {
    return err(e instanceof Error ? e.message : "Invalid JSON");
  }
  const exact = parseJsonWithExactInts(raw);
  if (exact.isErr()) return err(exact.error);
  const parsed = exact.value;
  if (!isPlainObject(parsed)) {
    return err("Document JSON must be a JSON object.");
  }
  const fields: Record<string, FsValue> = Object.create(null) as Record<string, FsValue>;
  for (const [key, value] of Object.entries(parsed)) {
    if (!key) return err("Field names must not be empty.");
    const origField = original && Object.hasOwn(original, key) ? original[key] : undefined;
    const converted = plainJsonToFsValue(value, false, origField);
    if (converted.isErr()) return err(`${key}: ${converted.error}`);
    fields[key] = converted.value;
  }
  return ok({ ...fields });
};
