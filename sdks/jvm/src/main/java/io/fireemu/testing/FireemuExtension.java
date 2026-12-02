package io.fireemu.testing;

import org.junit.jupiter.api.extension.AfterAllCallback;
import org.junit.jupiter.api.extension.AfterEachCallback;
import org.junit.jupiter.api.extension.BeforeAllCallback;
import org.junit.jupiter.api.extension.BeforeEachCallback;
import org.junit.jupiter.api.extension.ExtensionContext;
import org.junit.jupiter.api.extension.ParameterContext;
import org.junit.jupiter.api.extension.ParameterResolutionException;
import org.junit.jupiter.api.extension.ParameterResolver;

/**
 * JUnit 5 extension managing a {@link TestWorld}.
 *
 * <p>By default ({@link #of(TestWorldOptions)} / {@link #defaults()}), one suite-scoped world is
 * shared across sequential test methods and automatically rewound before each method. Concurrent
 * method execution on a suite-scoped extension is detected and rejected to prevent one test from
 * rewinding another test's writes.
 *
 * <p>For parallel JUnit classes, use {@link #perMethod(TestWorldOptions)} to isolate each test
 * method in its own world. In per-method mode, inject {@code TestWorld} as a test method parameter
 * (recommended, works across threads including {@code @Timeout(threadMode = SEPARATE_THREAD)}), or
 * call {@link #world()} on the test setup thread.
 */
public final class FireemuExtension
        implements BeforeAllCallback, BeforeEachCallback, AfterEachCallback, AfterAllCallback, ParameterResolver {
    private static final ExtensionContext.Namespace NS =
            ExtensionContext.Namespace.create(FireemuExtension.class);
    private static final String WORLD_KEY = "world";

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

    /**
     * Returns the active {@link TestWorld}. In {@link #perMethod} mode this reads the current
     * thread's world; for separate-thread test execution modes (such as JUnit's
     * {@code @Timeout(threadMode = SEPARATE_THREAD)}), accept {@code TestWorld} as a test method
     * parameter instead.
     */
    public TestWorld world() {
        if (perMethod) {
            TestWorld w = methodWorld.get();
            if (w == null) {
                throw new IllegalStateException(
                    "FireemuExtension (per-method) has no world on this thread; "
                    + "accept TestWorld as a test method parameter when running in a separate thread."
                );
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
    public boolean supportsParameter(ParameterContext parameterContext, ExtensionContext extensionContext)
            throws ParameterResolutionException {
        return parameterContext.getParameter().getType().equals(TestWorld.class);
    }

    @Override
    public Object resolveParameter(ParameterContext parameterContext, ExtensionContext extensionContext)
            throws ParameterResolutionException {
        if (perMethod && extensionContext != null) {
            TestWorld stored = extensionContext.getStore(NS).get(WORLD_KEY, TestWorld.class);
            if (stored != null) {
                return stored;
            }
        }
        return world();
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
            TestWorld w = TestWorld.start(options);
            methodWorld.set(w);
            if (context != null) {
                context.getStore(NS).put(WORLD_KEY, w);
            }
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
            TestWorld w = context != null ? context.getStore(NS).remove(WORLD_KEY, TestWorld.class) : null;
            TestWorld tl = methodWorld.get();
            methodWorld.remove();
            TestWorld toClose = w != null ? w : tl;
            if (toClose != null) {
                toClose.close();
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
