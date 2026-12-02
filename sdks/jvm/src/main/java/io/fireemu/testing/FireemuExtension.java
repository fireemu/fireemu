package io.fireemu.testing;

import org.junit.jupiter.api.extension.AfterAllCallback;
import org.junit.jupiter.api.extension.AfterEachCallback;
import org.junit.jupiter.api.extension.BeforeAllCallback;
import org.junit.jupiter.api.extension.BeforeEachCallback;
import org.junit.jupiter.api.extension.ExtensionContext;

/**
 * JUnit 5 extension managing a {@link TestWorld}.
 *
 * <p>By default ({@link #of(TestWorldOptions)} / {@link #defaults()}), one suite-scoped world is
 * shared across sequential test methods and automatically rewound before each method. Concurrent
 * method execution on a suite-scoped extension is detected and rejected to prevent one test from
 * rewinding another test's writes. For parallel JUnit classes, use
 * {@link #perMethod(TestWorldOptions)} to isolate each test method in its own world.
 */
public final class FireemuExtension
        implements BeforeAllCallback, BeforeEachCallback, AfterEachCallback, AfterAllCallback {
    private final TestWorldOptions options;
    private final boolean perMethod;
    private final Object lock = new Object();
    private TestWorld sharedWorld;
    private boolean firstTest = true;
    private String activeTestId;
    private final ThreadLocal<TestWorld> methodWorld = new ThreadLocal<>();

    private FireemuExtension(TestWorldOptions options, boolean perMethod) {
        this.options = options;
        this.perMethod = perMethod;
    }

    public static FireemuExtension of(TestWorldOptions options) {
        return new FireemuExtension(options, false);
    }

    public static FireemuExtension defaults() {
        return new FireemuExtension(TestWorldOptions.builder().build(), false);
    }

    public static FireemuExtension perMethod(TestWorldOptions options) {
        return new FireemuExtension(options, true);
    }

    public TestWorld world() {
        if (perMethod) {
            TestWorld w = methodWorld.get();
            if (w == null) {
                throw new IllegalStateException("FireemuExtension (per-method) has not been initialized for this test");
            }
            return w;
        }
        synchronized (lock) {
            if (sharedWorld == null) {
                throw new IllegalStateException("FireemuExtension has not been initialized yet");
            }
            return sharedWorld;
        }
    }

    @Override
    public void beforeAll(ExtensionContext context) throws Exception {
        if (perMethod) return;
        synchronized (lock) {
            this.sharedWorld = TestWorld.start(options);
            this.firstTest = true;
            this.activeTestId = null;
        }
    }

    @Override
    public void beforeEach(ExtensionContext context) throws Exception {
        if (perMethod) {
            methodWorld.set(TestWorld.start(options));
            return;
        }
        String testId = context != null ? context.getUniqueId() : Thread.currentThread().getName();
        boolean needsReset;
        TestWorld target;
        synchronized (lock) {
            if (activeTestId != null) {
                throw new IllegalStateException(
                    "FireemuExtension shares one suite-scoped TestWorld with automatic reset and does not "
                    + "support concurrent test methods (active: " + activeTestId + ", started: " + testId
                    + "). Run tests sequentially or use FireemuExtension.perMethod(options)."
                );
            }
            activeTestId = testId;
            if (firstTest) {
                firstTest = false;
                needsReset = false;
            } else {
                needsReset = true;
            }
            target = sharedWorld;
        }
        if (needsReset && target != null) {
            try {
                target.resetState();
            } catch (Throwable err) {
                synchronized (lock) {
                    if (testId.equals(activeTestId)) {
                        activeTestId = null;
                    }
                }
                throw err;
            }
        }
    }

    @Override
    public void afterEach(ExtensionContext context) {
        if (perMethod) {
            TestWorld w = methodWorld.get();
            methodWorld.remove();
            if (w != null) {
                w.close();
            }
            return;
        }
        String testId = context != null ? context.getUniqueId() : Thread.currentThread().getName();
        synchronized (lock) {
            if (testId.equals(activeTestId)) {
                activeTestId = null;
            }
        }
    }

    @Override
    public void afterAll(ExtensionContext context) {
        if (perMethod) return;
        synchronized (lock) {
            activeTestId = null;
            if (sharedWorld != null) {
                sharedWorld.close();
                sharedWorld = null;
            }
        }
    }
}
