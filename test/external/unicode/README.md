# Unicode inputs

These are unmodified Unicode Character Database files. The local names with a 17 suffix distinguish the older version of the same input. The version split follows the libraries used by fireemu 0.79.4.

* [Unicode 18.0.0 UCD.zip](https://www.unicode.org/Public/18.0.0/ucd/UCD.zip) supplies UnicodeData.txt, DerivedCoreProperties.txt, DerivedNormalizationProps.txt, NormalizationTest.txt, PropList.txt and SpecialCasing.txt.
* [Unicode 17.0.0 UCD.zip](https://www.unicode.org/Public/17.0.0/ucd/UCD.zip) supplies UnicodeData.txt and DerivedCoreProperties.txt (renamed UnicodeData17.txt and DerivedCoreProperties17.txt), auxiliary/WordBreakProperty.txt, auxiliary/WordBreakTest.txt and emoji/emoji-data.txt.
* [CaseFolding.txt from Unicode 9.0.0](https://www.unicode.org/Public/9.0.0/ucd/CaseFolding.txt) supplies default full folding for lexical analysis.
* [Unicode License v3](https://www.unicode.org/license.txt) covers the data and generated tables.

Verify the downloaded bytes against SHA256SUMS before regeneration. From the repository root, run `python3 scripts/generate-unicode.py` to emit the production and CBMC tables and `make conformance-unicode` to check them. When upgrading an input, review its version against the corresponding reference library and update SHA256SUMS explicitly.
