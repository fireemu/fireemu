package io.fireemu.testing;

import org.junit.jupiter.api.extension.AfterAllCallback;
import org.junit.jupiter.api.extension.BeforeAllCallback;
import org.junit.jupiter.api.extension.BeforeEachCallback;
import org.junit.jupiter.api.extension.ExtensionContext;

/**
 * JUnit 5 extension managing a suite-scoped {@link TestWorld} with automatic per-test state rewind.
 *
 * <pre>{@code
 * class MyFirestoreTest {
 *     @RegisterExtension
 *     static final FireemuExtension fireemu = FireemuExtension.of(
 *         TestWorldOptions.builder().services("auth", "firestore").build()
 *     );
 *
 *     @Test
 *     void writesDocument() {
 *         Endpoint fs = fireemu.world().endpoints().get("firestore");
 *         ...
 *     }
 * }
 * }</pre>
 */
public final class FireemuExtension implements BeforeAllCallback, BeforeEachCallback, AfterAllCallback {
    private final TestWorldOptions options;
    private TestWorld world;
    private boolean firstTest = true;

    private FireemuExtension(TestWorldOptions options) {
        this.options = options;
    }

    public static FireemuExtension of(TestWorldOptions options) {
        return new FireemuExtension(options);
    }

    public static FireemuExtension defaults() {
        return new FireemuExtension(TestWorldOptions.builder().build());
    }

    public TestWorld world() {
        if (world == null) {
            throw new IllegalStateException("FireemuExtension has not been initialized yet");
        }
        return world;
    }

    @Override
    public void beforeAll(ExtensionContext context) throws Exception {
        this.world = TestWorld.start(options);
        this.firstTest = true;
    }

    @Override
    public void beforeEach(ExtensionContext context) throws Exception {
        if (firstTest) {
            firstTest = false;
        } else {
            world.resetState();
        }
    }

    @Override
    public void afterAll(ExtensionContext context) {
        if (world != null) {
            world.close();
            world = null;
        }
    }
}
