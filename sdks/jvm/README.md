# Fireemu JVM Test World SDK (Java / Kotlin)

Zero-dependency Java 11+ / Kotlin Test World wrapper and JUnit 5 extension for [Fireemu](https://fireemu.github.io/).

## Prerequisites

Install the standalone `fireemu` binary (via Homebrew, Shell installer, Nix, or npm) and ensure `fireemu` is on `PATH` (or set `FIREEMU_BINARY_PATH`).

## Gradle

The extension requires JUnit 5. The SDK declares the Jupiter API as a compile-only dependency, so add Jupiter to your test suite and enable the JUnit Platform.

```kotlin
dependencies {
    testImplementation("io.github.fireemu:fireemu-testing:0.1.0")
    testImplementation("org.junit.jupiter:junit-jupiter:5.11.4")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher:1.11.4")
}

tasks.test { useJUnitPlatform() }
```

## Usage (JUnit 5)

```java
import io.fireemu.testing.*;
import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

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

With a static extension, `FireemuExtension.of(options)` shares one world across the class and resets it before each subsequent test. It rejects overlapping methods. For parallel tests, replace `of` with `FireemuExtension.perMethod(options)`. Each method gets a fresh world that closes after the test. A test method can take a `TestWorld` parameter in either mode.

## Firebase Admin SDK for Java

Add `testImplementation("com.google.firebase:firebase-admin:9.4.3")` for this example. Add these imports and the test method to the example above. The named app uses the world's dynamic Firestore endpoint and a local test credential. This configures Firestore only.

```java
import com.google.auth.oauth2.AccessToken;
import com.google.auth.oauth2.GoogleCredentials;
import com.google.cloud.firestore.FirestoreOptions;
import com.google.firebase.FirebaseApp;
import com.google.firebase.FirebaseOptions;
import com.google.firebase.cloud.FirestoreClient;
import java.util.Date;
import java.util.UUID;
import static org.junit.jupiter.api.Assertions.assertFalse;
```

```java
@Test
void readsFromEmulator(TestWorld world) throws Exception {
    Endpoint fs = world.endpoints().get("firestore");
    FirestoreOptions firestore = FirestoreOptions.newBuilder()
        .setProjectId(world.projectId())
        .setEmulatorHost(fs.host() + ":" + fs.port())
        .build();
    FirebaseOptions options = FirebaseOptions.builder()
        .setProjectId(world.projectId())
        .setCredentials(GoogleCredentials.create(
            new AccessToken("owner", new Date(System.currentTimeMillis() + 3600000L))))
        .setFirestoreOptions(firestore)
        .build();
    FirebaseApp app = FirebaseApp.initializeApp(options, UUID.randomUUID().toString());
    try {
        assertFalse(FirestoreClient.getFirestore(app)
            .document("users/missing").get().get().exists());
    } finally {
        app.delete();
    }
}
```
