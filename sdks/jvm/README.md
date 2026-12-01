# Fireemu JVM Test World SDK (Java / Kotlin)

Zero-dependency Java 11+ / Kotlin Test World wrapper and JUnit 5 extension for [Fireemu](https://fireemu.github.io/fireemu/).

## Prerequisites

Install the standalone `fireemu` binary (via Homebrew, Shell installer, Nix, or npm) and ensure `fireemu` is on `PATH` (or set `FIREEMU_BINARY_PATH`).

## Gradle

```kotlin
dependencies {
    testImplementation("io.github.fireemu:fireemu-testing:0.1.0")
}
```

## Usage (JUnit 5)

```java
class MyFirestoreTest {
    @RegisterExtension
    static final FireemuExtension fireemu = FireemuExtension.of(
        TestWorldOptions.builder()
            .projectId("demo-app")
            .services("auth", "firestore")
            .clockStart("2026-01-31T23:59:00Z")
            .build()
    );

    @Test
    void advancesClock() throws Exception {
        Endpoint fs = fireemu.world().endpoints().get("firestore");
        fireemu.world().clockAdvance(Duration.ofMinutes(1));
    }
}
```
