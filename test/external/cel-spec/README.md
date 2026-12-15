# CEL simple fixtures for Firebase Security Rules

The five unmodified textproto files come from [cel-expr/cel-spec at 3dd8162270505540492e4198a35717c173e1506a](https://github.com/cel-expr/cel-spec/tree/3dd8162270505540492e4198a35717c173e1506a/tests/simple/testdata), the parent of the commit removing the migrated test suite. The repository's Apache 2.0 license is included as LICENSE. SHA256SUMS covers the source files and license.

The derived file selected.json contains the original expressions and expected scalar values for the test IDs listed in extract.py. The extractor reads the pinned files offline. It decodes the selected single-line literals and scalar fields only. The selection precedes execution against either implementation.

| File | Selected / upstream | Scope and exclusions |
| --- | ---: | --- |
| basic | 8 / 42 | Ordinary decimal integers, strings, booleans and null. Skip alternate spellings, escape conventions, bytes, floating-point and min-int parsing, container results, external bindings and function resolution. |
| logic | 12 / 30 | Boolean truth tables, negation and homogeneous ternary expressions. Error absorption, heterogeneous branches and overload failures require CEL-specific type and error behavior. |
| comparisons | 40 / 524 | Representative same-type comparisons of signed integers, strings, booleans, null and homogeneous lists. Skip repeated spelling and collation variants, boolean ordering, maps, wrappers, mixed numeric types, NaN, signed zero, conversions and bindings. Membership is covered separately in lists. |
| integer_math | 30 / 64 | Signed arithmetic, exact division, remainder, unary minus and identities with scalar values. Omit uint, invalid overloads, overflow and zero-divisor errors. |
| lists | 8 / 39 | In-bounds integer indexing and membership on ordinary lists. Omit dynamic or unsigned operands, out-of-bounds errors, list addition and the CEL global size function. |

Other files are outside this sample. Rules counts UTF-16 code units for string length, so the general CEL string suite is unsuitable. Protobuf types, unknowns, optional values, macros, namespaces, type inference, temporal conversions and CEL extensions also require separate compatibility decisions. No claim of full CEL conformance is implied.

To check the source and derived data, run these commands in this directory.

```sh
shasum -a 256 -c SHA256SUMS
python3 extract.py | cmp - selected.json
```
