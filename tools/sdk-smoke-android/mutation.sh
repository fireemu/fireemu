#!/bin/sh
# Run real policy tests without copying the Android smoke client into a mutant.
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
export GRADLE_USER_HOME="${GRADLE_USER_HOME:-$root/.gradle-home}"
version=0.3.7
sha=b3aa9552c7175833c7ac143f588cb98959f29686972d64410edf7f4506296894
work=$(mktemp -d)
trap 'rm -r "$work"' EXIT
jar=$work/tmt.jar
if [ -n "${TMT_KOTLIN_JAR:-}" ]; then
    cp "$TMT_KOTLIN_JAR" "$jar"
else
    curl -fsSL --retry 2 "https://github.com/t-k/targeted-mutation-kotlin/releases/download/v$version/targeted-mutation-kotlin-$version-all.jar" -o "$jar"
fi
cd "$work"
if command -v sha256sum >/dev/null; then
    printf '%s  tmt.jar\n' "$sha" | sha256sum -c -
else
    printf '%s  tmt.jar\n' "$sha" | shasum -a 256 -c -
fi
mkdir -p project/src/main/kotlin project/src/test/kotlin
cd project
cp -R "$root/gradle" "$root/gradlew" "$root/gradle.properties" "$root/mutation/build.gradle" .
echo "rootProject.name = 'fireemu-smoke-policies'" >settings.gradle
cp "$root/src/main/kotlin/EndpointGuard.kt" "$root/src/main/kotlin/CaseReport.kt" src/main/kotlin/
cp "$root/src/test/kotlin/GuardTest.kt" "$root/src/test/kotlin/CaseReportTest.kt" src/test/kotlin/
analyze() {
    echo "Testing $2"
    java -jar "$jar" analyze --full --fail-on-empty --require-reached --fail-on-timeout --show-non-viable "$@"
}
analyze --include src/main/kotlin/EndpointGuard.kt --rule boolean-literal --rule condition-negation --rule range-boundary --rule membership-negation --rule integer-literal
analyze --include src/main/kotlin/CaseReport.kt --rule comparison-negation --rule logical-operator --rule logical-operand --rule method-alternative
