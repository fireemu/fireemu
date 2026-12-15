#!/bin/sh
set -eu
for package in *.deb; do dpkg-deb -x "$package" deps; done
export LD_LIBRARY_PATH="$PWD/deps/usr/lib/aarch64-linux-gnu"
deps/usr/bin/protoc -Isrc -Iconformance --cpp_out=. conformance/conformance.proto src/google/protobuf/test_messages_proto[23].proto
g++ -std=c++17 -O0 -I. -Iconformance -Ideps/usr/include -Isrc conformance/binary_json_conformance_suite.cc conformance/conformance_test.cc conformance/conformance_test_runner.cc conformance/conformance_test_main.cc conformance/text_format_conformance_suite.cc conformance/third_party/jsoncpp/jsoncpp.cpp conformance.pb.cc google/protobuf/test_messages_proto[23].pb.cc -L"$LD_LIBRARY_PATH" -lprotobuf -pthread -o conformance_test_runner
gcc -std=c11 -Wall -Wextra -Werror -I. -fPIC -shared -O2 femu_pb_binary.c FemuPbWire.c femu_utf8.c -o wire.so
chmod +x proto_binary.py
./proto_binary.py --check
./conformance_test_runner --enforce_recommended ./proto_binary.py >results 2>&1 || { cat results; exit 1; }
cat results
grep -Fqx 'CONFORMANCE SUITE PASSED: 651 successes, 1366 skipped, 0 expected failures, 0 unexpected failures.' results
grep -Fqx 'CONFORMANCE SUITE PASSED: 0 successes, 120 skipped, 0 expected failures, 0 unexpected failures.' results
awk '/^CONFORMANCE SUITE PASSED:/ { total += $4 } END { print total " cases, 0 differences" }' results
