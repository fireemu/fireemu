package io.fireemu.testing;

import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Configuration options for launching a Fireemu Test World. */
public final class TestWorldOptions {
    private final Path binaryPath;
    private final String projectId;
    private final List<String> services;
    private final Path configPath;
    private final Path firebaseJson;
    private final boolean noConfigDiscovery;
    private final Path importDir;
    private final String clockStart;
    private final boolean ui;
    private final Duration startupTimeout;
    private final Duration requestTimeout;
    private final List<String> extraArgs;
    private final Path workDir;

    private TestWorldOptions(Builder b) {
        this.binaryPath = b.binaryPath;
        this.projectId = b.projectId;
        this.services = Collections.unmodifiableList(new ArrayList<>(b.services));
        this.configPath = b.configPath;
        this.firebaseJson = b.firebaseJson;
        this.noConfigDiscovery = b.noConfigDiscovery;
        this.importDir = b.importDir;
        this.clockStart = b.clockStart;
        this.ui = b.ui;
        this.startupTimeout = b.startupTimeout;
        this.requestTimeout = b.requestTimeout;
        this.extraArgs = Collections.unmodifiableList(new ArrayList<>(b.extraArgs));
        this.workDir = b.workDir;
    }

    public static Builder builder() {
        return new Builder();
    }

    public Path binaryPath() { return binaryPath; }
    public String projectId() { return projectId; }
    public List<String> services() { return services; }
    public Path configPath() { return configPath; }
    public Path firebaseJson() { return firebaseJson; }
    public boolean noConfigDiscovery() { return noConfigDiscovery; }
    public Path importDir() { return importDir; }
    public String clockStart() { return clockStart; }
    public boolean ui() { return ui; }
    public Duration startupTimeout() { return startupTimeout; }
    public Duration requestTimeout() { return requestTimeout; }
    public List<String> extraArgs() { return extraArgs; }
    public Path workDir() { return workDir; }

    public static final class Builder {
        private Path binaryPath;
        private String projectId = "demo-fireemu";
        private List<String> services = List.of("auth", "firestore", "storage");
        private Path configPath;
        private Path firebaseJson;
        private boolean noConfigDiscovery;
        private Path importDir;
        private String clockStart;
        private boolean ui;
        private Duration startupTimeout = Duration.ofSeconds(30);
        private Duration requestTimeout = Duration.ofSeconds(80);
        private List<String> extraArgs = List.of();
        private Path workDir;

        public Builder binaryPath(Path binaryPath) { this.binaryPath = binaryPath; return this; }
        public Builder projectId(String projectId) { this.projectId = projectId; return this; }
        public Builder services(List<String> services) { this.services = services; return this; }
        public Builder services(String... services) { this.services = List.of(services); return this; }
        public Builder configPath(Path configPath) { this.configPath = configPath; return this; }
        public Builder firebaseJson(Path firebaseJson) { this.firebaseJson = firebaseJson; return this; }
        public Builder noConfigDiscovery(boolean noConfigDiscovery) { this.noConfigDiscovery = noConfigDiscovery; return this; }
        public Builder importDir(Path importDir) { this.importDir = importDir; return this; }
        public Builder clockStart(String clockStart) { this.clockStart = clockStart; return this; }
        public Builder ui(boolean ui) { this.ui = ui; return this; }
        public Builder startupTimeout(Duration startupTimeout) { this.startupTimeout = startupTimeout; return this; }
        public Builder requestTimeout(Duration requestTimeout) { this.requestTimeout = requestTimeout; return this; }
        public Builder extraArgs(List<String> extraArgs) { this.extraArgs = extraArgs; return this; }
        public Builder workDir(Path workDir) { this.workDir = workDir; return this; }

        public TestWorldOptions build() {
            return new TestWorldOptions(this);
        }
    }
}
