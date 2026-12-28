import { describe, expect, it } from "vitest";
import { fsFieldsToPlainJson, plainJsonToFsFields } from "./firestoreJson";

describe("firestoreJson", () => {
  it("converts Firestore REST fields to plain JSON", () => {
    const plain = fsFieldsToPlainJson({
      name: { stringValue: "Tokyo" },
      pop: { integerValue: "14000000" },
      ratio: { doubleValue: 1.5 },
      capital: { booleanValue: true },
      empty: { nullValue: null },
      tags: { arrayValue: { values: [{ stringValue: "a" }, { integerValue: "2" }] } },
      meta: { mapValue: { fields: { active: { booleanValue: false } } } },
    });
    expect(plain).toEqual({
      name: "Tokyo",
      pop: 14000000,
      ratio: 1.5,
      capital: true,
      empty: null,
      tags: ["a", 2],
      meta: { active: false },
    });
  });

  it("parses plain JSON objects into Firestore REST fields", () => {
    const parsed = plainJsonToFsFields(
      JSON.stringify({
        city: "Osaka",
        count: 42,
        score: 3.14,
        flag: false,
        nothing: null,
        items: ["x", { nested: 1 }],
      }),
    );
    expect(parsed.isOk()).toBe(true);
    expect(parsed._unsafeUnwrap()).toEqual({
      city: { stringValue: "Osaka" },
      count: { integerValue: "42" },
      score: { doubleValue: 3.14 },
      flag: { booleanValue: false },
      nothing: { nullValue: null },
      items: {
        arrayValue: {
          values: [
            { stringValue: "x" },
            { mapValue: { fields: { nested: { integerValue: "1" } } } },
          ],
        },
      },
    });
  });

  it("preserves original special Firestore types when unchanged in JSON mode", () => {
    const original = {
      createdAt: { timestampValue: "2026-08-29T12:00:00Z" },
      ref: { referenceValue: "projects/p/databases/(default)/documents/users/u1" },
      blob: { bytesValue: "AQID" },
      loc: { geoPointValue: { latitude: 35.6, longitude: 139.7 } },
      bigInt: { integerValue: "9007199254740993" },
      wholeDouble: { doubleValue: 5 },
      nested: {
        mapValue: {
          fields: {
            at: { timestampValue: "2026-08-29T12:00:00Z" },
            title: { stringValue: "old" },
          },
        },
      },
    };
    const plain = fsFieldsToPlainJson(original);
    (plain.nested as Record<string, unknown>).title = "new";
    const reparsed = plainJsonToFsFields(JSON.stringify(plain), original);
    expect(reparsed.isOk()).toBe(true);
    expect(reparsed._unsafeUnwrap()).toEqual({
      ...original,
      nested: {
        mapValue: {
          fields: {
            at: { timestampValue: "2026-08-29T12:00:00Z" },
            title: { stringValue: "new" },
          },
        },
      },
    });
  });

  it("rejects non-object roots, empty keys, and nested arrays", () => {
    expect(plainJsonToFsFields("[1,2]").isErr()).toBe(true);
    expect(plainJsonToFsFields("null").isErr()).toBe(true);
    expect(plainJsonToFsFields('{"": 1}').isErr()).toBe(true);
    expect(plainJsonToFsFields('{"bad": [[1]]}').isErr()).toBe(true);
    expect(plainJsonToFsFields("{bad").isErr()).toBe(true);
  });

  it("handles empty maps/arrays, type changes, new keys, and reordered array elements", () => {
    expect(
      fsFieldsToPlainJson({
        emptyArr: { arrayValue: {} },
        emptyMap: { mapValue: {} },
      }),
    ).toEqual({ emptyArr: [], emptyMap: {} });
    expect(fsFieldsToPlainJson(undefined)).toEqual({});

    const original = {
      list: {
        arrayValue: {
          values: [
            { timestampValue: "2026-08-29T12:00:00Z" },
            { doubleValue: 5 },
            { stringValue: "keep" },
          ],
        },
      },
      wasStringNowArray: { stringValue: "old" },
      wasStringNowMap: { stringValue: "old" },
      emptyMap: { mapValue: {} },
      deepArr: {
        arrayValue: {
          values: [
            { mapValue: { fields: { a: { integerValue: "1" }, b: { integerValue: "2" } } } },
          ],
        },
      },
    };
    const reparsed = plainJsonToFsFields(
      JSON.stringify({
        list: ["inserted", 5, "2026-08-29T12:00:00Z", "keep"],
        wasStringNowArray: ["x"],
        wasStringNowMap: { added: true },
        emptyMap: { fresh: 1 },
        deepArr: [{ a: 1, b: 2 }, { a: 1 }],
        brandNew: "hello",
      }),
      original,
    );
    expect(reparsed.isOk()).toBe(true);
    const out = reparsed._unsafeUnwrap();
    expect(Object.getPrototypeOf(out)).toBe(Object.prototype);
    expect(out.list).toEqual({
      arrayValue: {
        values: [
          { stringValue: "inserted" },
          { doubleValue: 5 },
          { timestampValue: "2026-08-29T12:00:00Z" },
          { stringValue: "keep" },
        ],
      },
    });
    expect(out.wasStringNowArray).toEqual({ arrayValue: { values: [{ stringValue: "x" }] } });
    expect(out.wasStringNowMap).toEqual({
      mapValue: { fields: { added: { booleanValue: true } } },
    });
    const mapField = out.wasStringNowMap;
    expect(mapField && "mapValue" in mapField).toBe(true);
    if (mapField && "mapValue" in mapField) {
      expect(Object.getPrototypeOf(mapField.mapValue.fields)).toBe(Object.prototype);
    }
    expect(out.emptyMap).toEqual({ mapValue: { fields: { fresh: { integerValue: "1" } } } });
    expect(out.brandNew).toEqual({ stringValue: "hello" });
  });

  it("preserves unchanged typed sibling fields inside edited array maps", () => {
    const original = {
      items: {
        arrayValue: {
          values: [
            {
              mapValue: {
                fields: {
                  at: { timestampValue: "2026-01-01T00:00:00Z" },
                  ref: { referenceValue: "projects/p/databases/(default)/documents/a/1" },
                  raw: { bytesValue: "AQID" },
                  n: { integerValue: "1" },
                },
              },
            },
          ],
        },
      },
    };
    // Edit only sibling field `n` (same array length)
    const edited = plainJsonToFsFields(
      JSON.stringify({
        items: [
          {
            at: "2026-01-01T00:00:00Z",
            ref: "projects/p/databases/(default)/documents/a/1",
            raw: "AQID",
            n: 2,
          },
        ],
      }),
      original,
    );
    expect(edited.isOk()).toBe(true);
    expect(edited._unsafeUnwrap().items).toEqual({
      arrayValue: {
        values: [
          {
            mapValue: {
              fields: {
                at: { timestampValue: "2026-01-01T00:00:00Z" },
                ref: { referenceValue: "projects/p/databases/(default)/documents/a/1" },
                raw: { bytesValue: "AQID" },
                n: { integerValue: "2" },
              },
            },
          },
        ],
      },
    });

    // Also preserve when an unrelated scalar element is inserted alongside the single edited map
    const inserted = plainJsonToFsFields(
      JSON.stringify({
        items: [
          "tag",
          {
            at: "2026-01-01T00:00:00Z",
            ref: "projects/p/databases/(default)/documents/a/1",
            raw: "AQID",
            n: 3,
          },
        ],
      }),
      original,
    );
    expect(inserted.isOk()).toBe(true);
    expect(inserted._unsafeUnwrap().items).toEqual({
      arrayValue: {
        values: [
          { stringValue: "tag" },
          {
            mapValue: {
              fields: {
                at: { timestampValue: "2026-01-01T00:00:00Z" },
                ref: { referenceValue: "projects/p/databases/(default)/documents/a/1" },
                raw: { bytesValue: "AQID" },
                n: { integerValue: "3" },
              },
            },
          },
        ],
      },
    });
  });

  it("preserves exact int64 integer literals and rejects out-of-range integers", () => {
    const okRes = plainJsonToFsFields(
      '{"safeMax": 9007199254740991, "safeMin": -9007199254740991, "bigPos": 9007199254740993, "bigNeg": -9007199254740993, "i64Max": 9223372036854775807, "i64Min": -9223372036854775808, "flt": 1.5}',
    );
    expect(okRes.isOk()).toBe(true);
    expect(okRes._unsafeUnwrap()).toEqual({
      safeMax: { integerValue: "9007199254740991" },
      safeMin: { integerValue: "-9007199254740991" },
      bigPos: { integerValue: "9007199254740993" },
      bigNeg: { integerValue: "-9007199254740993" },
      i64Max: { integerValue: "9223372036854775807" },
      i64Min: { integerValue: "-9223372036854775808" },
      flt: { doubleValue: 1.5 },
    });

    // Reject integers outside signed 64-bit bounds rather than silently rounding.
    expect(plainJsonToFsFields('{"tooBig": 9223372036854775808}').isErr()).toBe(true);
    expect(plainJsonToFsFields('{"tooSmall": -9223372036854775809}').isErr()).toBe(true);
  });

  it("preserves unedited large doubleValues, quoted int64 edits, swapped+edited array maps, and rejects excessive nesting", () => {
    // Unedited large doubleValue formatted without decimal point by JSON.stringify stays doubleValue
    const originalDoubles = {
      d53: { doubleValue: 9007199254740992 },
      d18: { doubleValue: 1.7e18 },
      d20: { doubleValue: 1e20 },
      bigInt: { integerValue: "9007199254740993" },
      other: { stringValue: "a" },
    };
    const plainText = JSON.stringify({
      ...fsFieldsToPlainJson(originalDoubles),
      bigInt: "9007199254740995",
      other: "b",
    });
    const saved = plainJsonToFsFields(plainText, originalDoubles);
    expect(saved.isOk()).toBe(true);
    expect(saved._unsafeUnwrap()).toEqual({
      d53: { doubleValue: 9007199254740992 },
      d18: { doubleValue: 1.7e18 },
      d20: { doubleValue: 1e20 },
      bigInt: { integerValue: "9007199254740995" },
      other: { stringValue: "b" },
    });

    // Swapped + edited array maps: [A, B] -> [B, A']
    const origArr = {
      items: {
        arrayValue: {
          values: [
            {
              mapValue: {
                fields: {
                  at: { timestampValue: "2026-01-01T00:00:00Z" },
                  n: { integerValue: "1" },
                },
              },
            },
            {
              mapValue: {
                fields: {
                  at: { timestampValue: "2026-02-02T00:00:00Z" },
                  n: { integerValue: "2" },
                },
              },
            },
          ],
        },
      },
    };
    const swapped = plainJsonToFsFields(
      JSON.stringify({
        items: [
          { at: "2026-02-02T00:00:00Z", n: 2 },
          { at: "2026-01-01T00:00:00Z", n: 99 },
        ],
      }),
      origArr,
    );
    expect(swapped.isOk()).toBe(true);
    expect(swapped._unsafeUnwrap().items).toEqual({
      arrayValue: {
        values: [
          {
            mapValue: {
              fields: {
                at: { timestampValue: "2026-02-02T00:00:00Z" },
                n: { integerValue: "2" },
              },
            },
          },
          {
            mapValue: {
              fields: {
                at: { timestampValue: "2026-01-01T00:00:00Z" },
                n: { integerValue: "99" },
              },
            },
          },
        ],
      },
    });

    // Deeply nested JSON returns an Err instead of throwing RangeError
    const deep = '{"a":'.repeat(150) + "1" + "}".repeat(150);
    expect(plainJsonToFsFields(deep).isErr()).toBe(true);
  });

  it("keeps a __proto__ field in the plain JSON so the server can refuse its reserved name", () => {
    // JSON.parse creates an own `__proto__` key, as a REST reply or a form map would.
    const fields = JSON.parse(
      '{"__proto__":{"nullValue":null},"m":{"mapValue":{"fields":{"__proto__":{"stringValue":"x"}}}}}',
    ) as Record<string, never>;
    const plain = fsFieldsToPlainJson(fields);
    const text = JSON.stringify(plain);
    expect(text).toBe('{"__proto__":null,"m":{"__proto__":"x"}}');
    // Converting the text back keeps the key, so the write reaches the server and is refused there.
    const back = plainJsonToFsFields(text)._unsafeUnwrap();
    expect(Object.keys(back)).toEqual(["__proto__", "m"]);
    expect(Object.getPrototypeOf(plain)).toBe(Object.prototype);
  });
});

it("retains REST types on round trip and when editing their plain values", () => {
  const original = {
    d: { doubleValue: 1 },
    t: { timestampValue: "2026-01-01T00:00:00Z" },
    r: { referenceValue: "projects/p/databases/(default)/documents/c/a" },
    b: { bytesValue: "AQID" },
    g: { geoPointValue: { latitude: 1, longitude: 2 } },
    a: { arrayValue: { values: [{ doubleValue: 1 }] } },
  };
  expect(
    plainJsonToFsFields(JSON.stringify(fsFieldsToPlainJson(original)), original)._unsafeUnwrap(),
  ).toEqual(original);
  const edited = {
    d: { doubleValue: 2 },
    t: { timestampValue: "2026-02-01T00:00:00Z" },
    r: { referenceValue: "projects/p/databases/(default)/documents/c/b" },
    b: { bytesValue: "BAUG" },
    g: { geoPointValue: { latitude: 3, longitude: 4 } },
    a: { arrayValue: { values: [{ doubleValue: 2 }] } },
  };
  expect(
    plainJsonToFsFields(JSON.stringify(fsFieldsToPlainJson(edited)), original)._unsafeUnwrap(),
  ).toEqual(edited);
});

it("validates edited special values and resolves relative references under the original database", () => {
  const original = {
    g: { geoPointValue: { latitude: 1, longitude: 2 } },
    d: { doubleValue: 1 },
    r: { referenceValue: "projects/p/databases/d/documents/c/a" },
  };
  expect(plainJsonToFsFields('{"r":null}', original)._unsafeUnwrap()).toEqual({
    r: { nullValue: null },
  });
  for (const g of [
    { latitude: "1", longitude: 2 },
    { latitude: 1, longitude: "2" },
    { latitude: 1, longitude: 2, extra: 0 },
  ]) {
    expect(plainJsonToFsFields(JSON.stringify({ g }), original).isErr()).toBe(true);
  }
  expect(plainJsonToFsFields('{"d":"NaN","r":"a/b","g":null}', original)._unsafeUnwrap()).toEqual({
    d: { doubleValue: "NaN" },
    r: { referenceValue: "projects/p/databases/d/documents/a/b" },
    g: { nullValue: null },
  });
  expect(plainJsonToFsFields('{"d":null}', original)._unsafeUnwrap()).toEqual({
    d: { nullValue: null },
  });
});

it("preserves the original wire values when plain JSON erases a zero sign", () => {
  const original = {
    zero: { doubleValue: -0 },
    nested: { mapValue: { fields: { zero: { doubleValue: -0 } } } },
    special: { doubleValue: "Infinity" as const },
    large: { integerValue: "9223372036854775807" },
    empty: { arrayValue: {} },
    map: { mapValue: {} },
    flag: { booleanValue: false },
    text: { stringValue: "NaN" },
    nil: { nullValue: null },
  };
  const raw = JSON.stringify(fsFieldsToPlainJson(original));
  expect(plainJsonToFsFields(raw, original)._unsafeUnwrap()).toEqual(original);
});

it("allows ordinary strings after doubles and in formerly typed array positions", () => {
  const original = {
    d: { doubleValue: 1.5 },
    a: {
      arrayValue: { values: [{ timestampValue: "2020-01-01T00:00:00Z" }, { integerValue: "1" }] },
    },
  };
  expect(plainJsonToFsFields('{"d":"hello","a":["hello",1]}', original)._unsafeUnwrap()).toEqual({
    d: { stringValue: "hello" },
    a: { arrayValue: { values: [{ stringValue: "hello" }, { integerValue: "1" }] } },
  });
});
