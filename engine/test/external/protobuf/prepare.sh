#!/bin/bash
# protobuf v21.12, commit f0dc78d7e6e331b8c6bb2d5283e06aa26883ca7c.
set -eu
work=build/protobuf-v21.12
mkdir -p "$work"
fetch() {
  if ! test -f "$work/$2"; then
    curl -fsSL "$1" -o "$work/$2.tmp"
    mv "$work/$2.tmp" "$work/$2"
  fi
  echo "$3  $work/$2" | shasum -a 256 -c -
}
fetch https://codeload.github.com/protocolbuffers/protobuf/tar.gz/refs/tags/v21.12 source.tar.gz 22fdaf641b31655d4b2297f9981fa5203b2866f8332d3c6333f6b0107bb320de
tar xzf "$work/source.tar.gz" -C "$work" --strip-components=1 protobuf-21.12/conformance protobuf-21.12/src
deb() {
  fetch "https://deb.debian.org/debian/pool/main/p/protobuf/${1}_3.21.12-3+deb12u1_arm64.deb" "$1.deb" "$2"
}
deb libprotobuf-dev 92b1c87b95d99a06ba9e7ac2f29d791a6992d65ae41725438197f61d97404228
deb libprotobuf32 1b0ee5895cda518b5ca1b9c38f33c5d303869f861c42a749f94d4c177d867954
deb libprotoc32 0c9c6ce5aaef97ae182dfe4b4d51bd03bb2f89e7958c4039c9388abb3f449d70
deb protobuf-compiler e85526fb690bdc01f99d2ae00526b63ad01b8a772e5adb4b359988ed759b1d62
cp verification/pict/proto_binary.tsv test/external/protobuf/build.sh test/conformance/proto_binary.py native/codec/femu_pb_binary.* native/codec/generated/FemuPbWire.[ch] native/codec/femu_pb_groups.h native/runtime/{pal,femu_simd_scan,femu_krml_runtime}.h native/base/femu_{slice.h,utf8.c} "$work/"
protoc -I"$work/src" --include_imports --descriptor_set_out="$work/schema.pb" google/protobuf/test_messages_proto3.proto
uv run --with protobuf==7.37.0 python -B test/conformance/proto_binary.py --schema "$work/schema.pb" >"$work/schema.json"
sbx vault --cwd "$PWD/$work" --image gcc:14 --cpus 3 --memory 4G -- sh build.sh
