package io.fireemu.testing;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Isolated Fireemu daemon managed via {@code --ready-file} and {@code --owner-stdin}.
 * Uses only the Java 11+ standard library.
 */
public final class TestWorld implements AutoCloseable {
    static String snapshotSegment(String name) {
        if (name.equals(".") || name.equals("..")) return name.replace(".", "%2E");
        return URLEncoder.encode(name, StandardCharsets.UTF_8).replace("+", "%20");
    }

    private static final String BASELINE_SNAPSHOT = "__fireemu_baseline__";
    private static final Map<String, String> ENDPOINT_ENV_MAP = Map.ofEntries(
        Map.entry("firestore", "FIRESTORE_EMULATOR_HOST"),
        Map.entry("auth", "FIREBASE_AUTH_EMULATOR_HOST"),
        Map.entry("storage", "FIREBASE_STORAGE_EMULATOR_HOST"),
        Map.entry("functions", "FIREEMU_FUNCTIONS_HOST"),
        Map.entry("eventarc", "CLOUD_EVENTARC_EMULATOR_HOST"),
        Map.entry("tasks", "CLOUD_TASKS_EMULATOR_HOST"),
        Map.entry("pubsub", "PUBSUB_EMULATOR_HOST"),
        Map.entry("database", "FIREBASE_DATABASE_EMULATOR_HOST"),
        Map.entry("appcheck", "FIREEMU_APP_CHECK_EMULATOR_HOST"),
        Map.entry("hub", "FIREBASE_EMULATOR_HUB"),
        Map.entry("logging", "FIREBASE_LOGGING_EMULATOR_HOST")
    );

    private final String projectId;
    private final Path tempDir;
    private final Thread stderrReader;
    private final Process process;
    private final OutputStream stdin;
    private final HttpClient httpClient;
    private final Duration requestTimeout;
    private final URI controlOrigin;
    private final String controlToken;
    private final Map<String, String> environment;
    private final Map<String, Endpoint> endpoints;
    private final String uiUrl;
    private final String hostingUrl;
    private final AtomicInteger checkpointSeq = new AtomicInteger();

    private volatile boolean closed;
    private volatile boolean hasBaseline;
    private volatile Throwable baselineError;

    private TestWorld(TestWorldOptions options) throws IOException, InterruptedException {
        Path binary = resolveBinary(options.binaryPath());
        this.projectId = options.projectId();
        this.requestTimeout = options.requestTimeout();
        this.tempDir = Files.createTempDirectory("fireemu-jvm-world-");
        Path readyFile = tempDir.resolve("ready.json");
        Path stderrFile = tempDir.resolve("daemon.stderr.log");

        List<String> cmd = new ArrayList<>();
        cmd.add(binary.toString());
        cmd.add("up");
        cmd.add("--project"); cmd.add(projectId);
        cmd.add("--only"); cmd.add(String.join(",", options.services()));
        cmd.add("--ready-file"); cmd.add(readyFile.toString());
        cmd.add("--owner-stdin");
        cmd.add("--log-verbosity"); cmd.add("quiet");
        cmd.add("--firestore-port"); cmd.add("0");
        cmd.add("--http-port"); cmd.add("0");
        cmd.add("--storage-port"); cmd.add("0");
        cmd.add("--functions-port"); cmd.add("0");
        cmd.add("--eventarc-port"); cmd.add("0");
        cmd.add("--tasks-port"); cmd.add("0");
        cmd.add("--pubsub-port"); cmd.add("0");
        cmd.add("--database-port"); cmd.add("0");
        cmd.add("--logging-port"); cmd.add("0");
        cmd.add("--hub-port"); cmd.add("0");
        cmd.add("--ui-port"); cmd.add(options.ui() ? "auto" : "0");
        if (options.configPath() != null) {
            cmd.add("--config"); cmd.add(options.configPath().toString());
        }
        if (options.firebaseJson() != null) {
            cmd.add("--firebase-json"); cmd.add(options.firebaseJson().toString());
        }
        if (options.noConfigDiscovery()) {
            cmd.add("--no-config-discovery");
        }
        if (options.importDir() != null) {
            cmd.add("--import"); cmd.add(options.importDir().toString());
        }
        if (options.clockStart() != null && !options.clockStart().isEmpty()) {
            cmd.add("--clock-start"); cmd.add(options.clockStart());
        }
        if (options.services().contains("hosting")) {
            cmd.add("--hosting-port"); cmd.add("0");
        }
        cmd.addAll(options.extraArgs());

        ProcessBuilder pb = new ProcessBuilder(cmd);
        if (options.workDir() != null) {
            pb.directory(options.workDir().toFile());
        }
        pb.redirectOutput(ProcessBuilder.Redirect.DISCARD);

        this.process = pb.start();
        this.stdin = process.getOutputStream();
        this.stderrReader = new Thread(() -> drainDiagnostics(process.getErrorStream(), stderrFile),
                "fireemu-stderr-" + process.pid());
        stderrReader.setDaemon(true);
        stderrReader.start();
        try {
            this.httpClient = HttpClient.newBuilder()
                .followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(Duration.ofSeconds(10))
                .build();
            Map<String, Object> desc = waitForReady(readyFile, stderrFile, options.startupTimeout());
            String controlUrl = String.valueOf(desc.get("controlUrl")).replaceAll("/+$", "");
            this.controlOrigin = URI.create(controlUrl);
            this.controlToken = String.valueOf(desc.get("controlToken"));
            this.uiUrl = desc.get("uiUrl") != null ? String.valueOf(desc.get("uiUrl")) : null;
            this.hostingUrl = desc.get("hostingUrl") != null ? String.valueOf(desc.get("hostingUrl")) : null;

            Map<String, String> env = new LinkedHashMap<>();
            Object rawEnv = desc.get("environment");
            if (rawEnv instanceof Map<?, ?>) {
                for (Map.Entry<?, ?> e : ((Map<?, ?>) rawEnv).entrySet()) {
                    if (e.getKey() != null && e.getValue() != null) {
                        env.put(String.valueOf(e.getKey()), String.valueOf(e.getValue()));
                    }
                }
            }
            this.environment = Collections.unmodifiableMap(env);

            Map<String, Endpoint> eps = new LinkedHashMap<>();
            eps.put("control", parseEndpoint(controlUrl));
            for (Map.Entry<String, String> e : ENDPOINT_ENV_MAP.entrySet()) {
                String val = env.get(e.getValue());
                if (val != null && !val.isEmpty()) {
                    eps.put(e.getKey(), parseEndpoint(val));
                }
            }
            if (hostingUrl != null && !hostingUrl.isEmpty()) {
                eps.put("hosting", parseEndpoint(hostingUrl));
            }
            this.endpoints = Collections.unmodifiableMap(eps);

            control("GET", "/health/ready", null);
            try {
                control("POST", "/v1/sessions/default/snapshots", Map.of("name", BASELINE_SNAPSHOT));
                this.hasBaseline = true;
            } catch (Throwable err) {
                this.hasBaseline = false;
                this.baselineError = err;
            }
        } catch (Throwable err) {
            close();
            if (err instanceof IOException) throw (IOException) err;
            if (err instanceof InterruptedException) throw (InterruptedException) err;
            if (err instanceof RuntimeException) throw (RuntimeException) err;
            throw new RuntimeException(err);
        }
    }

    public static TestWorld start(TestWorldOptions options) throws IOException, InterruptedException {
        return new TestWorld(options);
    }

    public static TestWorld start() throws IOException, InterruptedException {
        return new TestWorld(TestWorldOptions.builder().build());
    }

    private static Path resolveBinary(Path explicit) {
        if (explicit != null) {
            if (!Files.isRegularFile(explicit)) {
                throw new IllegalArgumentException("fireemu binary not found: " + explicit);
            }
            return explicit;
        }
        String envPath = System.getenv("FIREEMU_BINARY_PATH");
        if (envPath != null && !envPath.isEmpty()) {
            Path p = Path.of(envPath);
            if (Files.isRegularFile(p)) return p;
        }
        String pathEnv = System.getenv("PATH");
        boolean isWin = System.getProperty("os.name", "").toLowerCase().contains("win");
        String exeName = isWin ? "fireemu.exe" : "fireemu";
        if (pathEnv != null) {
            for (String dir : pathEnv.split(java.io.File.pathSeparator)) {
                if (dir.isEmpty()) continue;
                Path candidate = Path.of(dir, exeName);
                if (Files.isRegularFile(candidate) && Files.isExecutable(candidate)) {
                    return candidate;
                }
            }
        }
        throw new IllegalStateException("fireemu binary not found on PATH or FIREEMU_BINARY_PATH");
    }

    private static final class DiagnosticLine extends java.io.ByteArrayOutputStream {
        private static final int LIMIT = 128 * 1024;
        private boolean drop;

        void append(byte[] chunk, int start, int len) {
            if (drop) return;
            int head = Math.min(len, Math.max(0, 8 - size()));
            write(chunk, start, head);
            if (size() < 8) return;
            if (size() == 8 && !matches(toString(StandardCharsets.UTF_8))) {
                drop = true;
                return;
            }
            write(chunk, start + head, Math.min(len - head, LIMIT - size()));
        }

        private boolean matches(String line) {
            return line.startsWith("warning:") || line.startsWith("note:");
        }

        void forward() {
            String line = toString(StandardCharsets.UTF_8);
            if (matches(line)) System.err.print(line + "\n");
            reset();
            drop = false;
        }
    }

    private static void drainDiagnostics(InputStream input, Path file) {
        var pending = new DiagnosticLine();
        OutputStream destination;
        try {
            destination = Files.newOutputStream(file);
        } catch (IOException ignored) {
            destination = OutputStream.nullOutputStream();
        }
        try (InputStream stream = input; OutputStream log = destination) {
            byte[] chunk = new byte[16384];
            int count;
            boolean logging = true;
            while (!Thread.currentThread().isInterrupted() && (count = stream.read(chunk)) != -1) {
                if (logging) {
                    try {
                        log.write(chunk, 0, count);
                    } catch (IOException ignored) {
                        logging = false;
                    }
                }
                int start = 0;
                for (int i = 0; i < count; i++) {
                    if (chunk[i] == '\n') {
                        pending.append(chunk, start, i - start);
                        pending.forward();
                        start = i + 1;
                    }
                }
                pending.append(chunk, start, count - start);
            }
        } catch (IOException ignored) {
            // The process may have closed its streams during teardown.
        } finally {
            pending.forward();
        }
    }

    private boolean diagnosticsWaited;

    private void awaitDiagnostics() throws InterruptedException {
        if (diagnosticsWaited) return;
        diagnosticsWaited = true;
        try {
            stderrReader.join(2000);
        } finally {
            if (stderrReader.isAlive()) stderrReader.interrupt();
        }
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> waitForReady(Path readyFile, Path stderrFile, Duration timeout)
            throws IOException, InterruptedException {
        long deadline = System.nanoTime() + timeout.toNanos();
        while (System.nanoTime() < deadline) {
            if (!process.isAlive()) {
                awaitDiagnostics();
                String stderr = "";
                if (Files.exists(stderrFile)) {
                    try {
                        stderr = new String(Files.readAllBytes(stderrFile), StandardCharsets.UTF_8);
                    } catch (IOException ignored) {
                        // Preserve the daemon exit code if the temporary log is unreadable.
                    }
                }
                throw new IllegalStateException("fireemu exited before ready (" + process.exitValue() + "): " + stderr);
            }
            if (Files.isRegularFile(readyFile)) {
                try {
                    Object parsed = MiniJson.parse(Files.readString(readyFile));
                    if (parsed instanceof Map<?, ?>) {
                        Map<String, Object> desc = (Map<String, Object>) parsed;
                        Object sv = desc.get("schemaVersion");
                        Object dp = desc.get("pid");
                        Object cu = desc.get("controlUrl");
                        Object ct = desc.get("controlToken");
                        if (sv instanceof Number && ((Number) sv).intValue() == 1
                                && dp instanceof Number && ((Number) dp).longValue() > 0
                                && cu instanceof String && !((String) cu).isEmpty()
                                && ct instanceof String && !((String) ct).isEmpty()) {
                            return desc;
                        }
                    }
                } catch (RuntimeException | IOException ignored) {
                    // Ready file may still be mid-write.
                }
            }
            Thread.sleep(10);
        }
        throw new IllegalStateException("fireemu test world startup timed out");
    }

    private static Endpoint parseEndpoint(String raw) {
        String target = raw.contains("://") ? raw : "http://" + raw;
        URI uri = URI.create(target);
        int port = uri.getPort();
        if (port < 0) port = "https".equals(uri.getScheme()) ? 443 : 80;
        String host = uri.getHost() != null ? uri.getHost() : "127.0.0.1";
        return new Endpoint(host, port, uri.getScheme() + "://" + host + ":" + port);
    }

    public String projectId() { return projectId; }
    public Map<String, Endpoint> endpoints() { return endpoints; }
    public Map<String, String> environment() { return environment; }
    public String uiUrl() { return uiUrl; }
    public String hostingUrl() { return hostingUrl; }

    /**
     * How much longer than the requested wait an awaitIdle request may take: the daemon holds
     * the answer for up to {@code timeoutSeconds} and then still has to send it.
     */
    static final Duration AWAIT_IDLE_REQUEST_MARGIN = Duration.ofSeconds(5);

    /** The HTTP timeout of one awaitIdle request: long enough for the daemon's own wait. */
    static Duration awaitIdleRequestTimeout(Duration requestTimeout, int timeoutSeconds) {
        Duration wait = Duration.ofSeconds(timeoutSeconds).plus(AWAIT_IDLE_REQUEST_MARGIN);
        return wait.compareTo(requestTimeout) > 0 ? wait : requestTimeout;
    }

    public Map<String, Object> control(String method, String path, Object body)
            throws IOException, InterruptedException {
        return control(method, path, body, requestTimeout);
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> control(String method, String path, Object body, Duration timeout)
            throws IOException, InterruptedException {
        if (closed) throw new IllegalStateException("TestWorld is closed");
        if (path == null || !path.startsWith("/") || path.startsWith("//")) {
            throw new IllegalArgumentException("control path must start with '/': " + path);
        }
        URI target = controlOrigin.resolve(path);
        if (!controlOrigin.getScheme().equals(target.getScheme())
                || !controlOrigin.getAuthority().equals(target.getAuthority())) {
            throw new IllegalArgumentException("control path resolves outside control origin: " + path);
        }
        HttpRequest.Builder req = HttpRequest.newBuilder(target)
            .timeout(timeout)
            .header("Authorization", "Bearer " + controlToken);
        if (body != null) {
            String json = MiniJson.stringify(body);
            req.header("Content-Type", "application/json")
               .method(method.toUpperCase(), HttpRequest.BodyPublishers.ofString(json));
        } else {
            req.method(method.toUpperCase(), HttpRequest.BodyPublishers.noBody());
        }
        HttpResponse<String> resp = httpClient.send(req.build(), HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
            throw new IOException("fireemu control " + method + " " + path + " failed (" + resp.statusCode() + "): " + resp.body());
        }
        if (resp.body() == null || resp.body().isEmpty()) {
            return Collections.emptyMap();
        }
        Object parsed = MiniJson.parse(resp.body());
        return parsed instanceof Map<?, ?> ? (Map<String, Object>) parsed : Map.of("value", parsed);
    }

    public void resetState() throws IOException, InterruptedException {
        if (!hasBaseline) {
            throw new IllegalStateException("startup baseline snapshot was not captured", baselineError);
        }
        String encoded = snapshotSegment(BASELINE_SNAPSHOT);
        control("POST", "/v1/sessions/default/snapshots/" + encoded + ":restore", Map.of("waitForFunctions", true));
    }

    public void rebaseline() throws IOException, InterruptedException {
        control("POST", "/v1/sessions/default/snapshots", Map.of("name", BASELINE_SNAPSHOT));
        this.hasBaseline = true;
        this.baselineError = null;
    }

    public String checkpoint(String name) throws IOException, InterruptedException {
        String resolved = (name == null || name.isEmpty())
            ? "cp-" + checkpointSeq.incrementAndGet() + "-" + UUID.randomUUID().toString().substring(0, 8)
            : name;
        if (BASELINE_SNAPSHOT.equals(resolved)) {
            throw new IllegalArgumentException("checkpoint name is reserved");
        }
        control("POST", "/v1/sessions/default/snapshots", Map.of("name", resolved));
        return resolved;
    }

    public void restore(String name) throws IOException, InterruptedException {
        if (name == null || name.isEmpty()) throw new IllegalArgumentException("checkpoint name must be non-empty");
        String encoded = snapshotSegment(name);
        control("POST", "/v1/sessions/default/snapshots/" + encoded + ":restore", Map.of("waitForFunctions", true));
    }

    public void deleteCheckpoint(String name) throws IOException, InterruptedException {
        if (name == null || name.isEmpty() || BASELINE_SNAPSHOT.equals(name)) {
            throw new IllegalArgumentException("checkpoint name must be non-empty and non-reserved");
        }
        String encoded = snapshotSegment(name);
        control("DELETE", "/v1/sessions/default/snapshots/" + encoded, null);
    }

    public Map<String, Object> clockGet() throws IOException, InterruptedException {
        return control("GET", "/v1/sessions/default", null);
    }

    public Map<String, Object> clockFreeze() throws IOException, InterruptedException {
        return control("POST", "/v1/sessions/default/clock:freeze", Map.of());
    }

    public Map<String, Object> clockResume() throws IOException, InterruptedException {
        return control("POST", "/v1/sessions/default/clock:resume", Map.of());
    }

    public Map<String, Object> clockSet(String instant, boolean allowBackwards) throws IOException, InterruptedException {
        return control("POST", "/v1/sessions/default/clock:set", Map.of("instant", instant, "allowBackwards", allowBackwards));
    }

    public Map<String, Object> clockAdvance(Duration duration) throws IOException, InterruptedException {
        return control("POST", "/v1/sessions/default/clock:advance", Map.of("millis", duration.toMillis()));
    }

    public Map<String, Object> clockAdvanceTo(String instant) throws IOException, InterruptedException {
        return control("POST", "/v1/sessions/default/clock:advanceTo", Map.of("instant", instant));
    }

    public Map<String, Object> clockRunDue(int budget) throws IOException, InterruptedException {
        if (budget < 1 || budget > 10000) {
            throw new IllegalArgumentException("budget must be between 1 and 10000");
        }
        return control("POST", "/v1/sessions/default/clock:runDue", Map.of("budget", budget));
    }

    public Map<String, Object> awaitIdle(String scope, int timeoutSeconds) throws IOException, InterruptedException {
        String resolvedScope = (scope == null || scope.isEmpty()) ? "runnable" : scope;
        if (!"runnable".equals(resolvedScope) && !"all".equals(resolvedScope)) {
            throw new IllegalArgumentException("scope must be 'runnable' or 'all'");
        }
        if (timeoutSeconds < 0 || timeoutSeconds > 600) {
            throw new IllegalArgumentException("timeoutSeconds must be between 0 and 600");
        }
        return control("POST", "/v1/sessions/default:awaitIdle",
            Map.of("scope", resolvedScope, "timeoutSeconds", timeoutSeconds),
            awaitIdleRequestTimeout(requestTimeout, timeoutSeconds));
    }

    @Override
    public void close() {
        if (closed) return;
        closed = true;
        try {
            stdin.close();
        } catch (IOException ignored) {
        }
        if (process.isAlive()) {
            // Process.destroy() also closes the stderr pipe before the reader can drain it.
            process.toHandle().destroy();
            try {
                if (!process.waitFor(5, TimeUnit.SECONDS)) {
                    process.toHandle().destroyForcibly();
                    process.waitFor(5, TimeUnit.SECONDS);
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                process.toHandle().destroyForcibly();
            }
        }
        try {
            awaitDiagnostics();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        deleteRecursively(tempDir);
    }

    private static void deleteRecursively(Path dir) {
        if (!Files.exists(dir)) return;
        try (var stream = Files.walk(dir)) {
            stream.sorted((a, b) -> b.compareTo(a)).forEach(p -> {
                try { Files.deleteIfExists(p); } catch (IOException ignored) {}
            });
        } catch (IOException ignored) {
        }
    }
}
