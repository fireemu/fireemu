// Package fireemu provides a lightweight Go testing.TB wrapper for fireemu Test Worlds.
//
// It speaks the `fireemu up --ready-file ... --owner-stdin`
// readiness contract and Control REST API.
package fireemu

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
)

const (
	baselineSnapshot  = "__fireemu_baseline__"
	defaultClockStart = "2026-01-01T00:00:00Z"
)

// Endpoint describes a bound service address.
type Endpoint struct {
	Host string
	Port int
	URL  string
}

// Options configures a fireemu Test World.
type Options struct {
	BinaryPath        string
	ProjectID         string
	Services          []string
	ConfigPath        string
	FirebaseJSON      string
	NoConfigDiscovery bool
	ImportDir         string
	ClockStart        string
	RealtimeClock     bool
	UI                bool
	StartupTimeout    time.Duration
	RequestTimeout    time.Duration
	ExtraArgs         []string
	WorkDir           string
}

type readyDescriptor struct {
	AssertionToken      string            `json:"assertionToken"`
	FirestoreAssertHost string            `json:"firestoreAssertHost"`
	SchemaVersion       int               `json:"schemaVersion"`
	PID                 int               `json:"pid"`
	ProjectID           string            `json:"projectId"`
	ControlURL          string            `json:"controlUrl"`
	ControlToken        string            `json:"controlToken"`
	UIURL               string            `json:"uiUrl"`
	HostingURL          string            `json:"hostingUrl"`
	Environment         map[string]string `json:"environment"`
}

// World owns an isolated fireemu daemon process and provides Control API helpers.
type World struct {
	parent      *World
	ProjectID   string
	Endpoints   map[string]Endpoint
	Environment map[string]string
	UIURL       string
	HostingURL  string

	controlURL     string
	assertionToken string
	assertHost     string
	controlToken   string
	client         *http.Client
	cmd            *exec.Cmd
	stdin          io.WriteCloser
	exited         chan error
	dir            string
	workDir        string
	hasBaseline    bool
	baselineError  error

	mu                          sync.Mutex
	closed                      bool
	checkpointSeq               int
	failureEpoch                uint64
	checkedEpoch                *float64
	checkedEvents, checkedTasks float64
}

var endpointEnvVars = map[string]string{
	"firestore": "FIRESTORE_EMULATOR_HOST",
	"auth":      "FIREBASE_AUTH_EMULATOR_HOST",
	"storage":   "FIREBASE_STORAGE_EMULATOR_HOST",
	"functions": "FIREEMU_FUNCTIONS_HOST",
	"eventarc":  "CLOUD_EVENTARC_EMULATOR_HOST",
	"tasks":     "CLOUD_TASKS_EMULATOR_HOST",
	"pubsub":    "PUBSUB_EMULATOR_HOST",
	"database":  "FIREBASE_DATABASE_EMULATOR_HOST",
	"appcheck":  "FIREEMU_APP_CHECK_EMULATOR_HOST",
	"hub":       "FIREBASE_EMULATOR_HUB",
	"logging":   "FIREBASE_LOGGING_EMULATOR_HOST",
}

var managedEnvVars = map[string]struct{}{
	"FIRESTORE_EMULATOR_HOST":             {},
	"FIREBASE_AUTH_EMULATOR_HOST":         {},
	"FIREBASE_STORAGE_EMULATOR_HOST":      {},
	"FIREEMU_FUNCTIONS_HOST":              {},
	"FIREEMU_HOSTING_HOST":                {},
	"CLOUD_EVENTARC_EMULATOR_HOST":        {},
	"CLOUD_TASKS_EMULATOR_HOST":           {},
	"PUBSUB_EMULATOR_HOST":                {},
	"FIREBASE_DATABASE_EMULATOR_HOST":     {},
	"FIREEMU_APP_CHECK_EMULATOR_HOST":     {},
	"FIREBASE_EMULATOR_HUB":               {},
	"FIREBASE_LOGGING_EMULATOR_HOST":      {},
	"FIREBASE_CONFIG":                     {},
	"FIREBASE_FIRESTORE_EMULATOR_ADDRESS": {},
	"STORAGE_EMULATOR_HOST":               {},
	"FIREEMU_CONTROL_TOKEN":               {},
	"FIREEMU_CONTROL_URL":                 {},
	"FIREEMU_AUTH_JWKS_URL":               {},
	"FIREEMU_APP_CHECK_JWKS_URL":          {},
	"FIREEMU_APP_CHECK_DEBUG_TOKEN_URL":   {},
}

// Start launches a new fireemu Test World and registers automatic cleanup on tb.
func Start(tb testing.TB, opts Options) *World {
	tb.Helper()
	w, err := New(opts)
	if err != nil {
		tb.Fatalf("fireemu.Start: %v", err)
	}
	tb.Cleanup(func() {
		_ = w.Close()
	})
	return w
}

// New launches a new fireemu Test World without binding it to testing.TB.
func New(opts Options) (*World, error) {
	bin := opts.BinaryPath
	if bin == "" {
		if envBin := os.Getenv("FIREEMU_BINARY_PATH"); envBin != "" {
			bin = envBin
		} else {
			found, err := exec.LookPath("fireemu")
			if err != nil {
				return nil, fmt.Errorf("fireemu binary not found on PATH or FIREEMU_BINARY_PATH: %w", err)
			}
			bin = found
		}
	}
	projectID := opts.ProjectID
	if projectID == "" {
		projectID = "demo-fireemu"
	}
	services := opts.Services
	if len(services) == 0 {
		services = []string{"auth", "firestore", "storage"}
		named, off := configOptions(opts.ExtraArgs)
		discover := opts.ConfigPath == "" && !named && !opts.NoConfigDiscovery && !off
		if opts.Services == nil && (opts.FirebaseJSON != "" || discover) {
			path := opts.FirebaseJSON
			if path == "" {
				path = "firebase.json"
			}
			if !filepath.IsAbs(path) {
				path = filepath.Join(opts.WorkDir, path)
			}
			var config struct {
				Functions json.RawMessage            `json:"functions"`
				Hosting   json.RawMessage            `json:"hosting"`
				Emulators map[string]json.RawMessage `json:"emulators"`
			}
			var data []byte
			if _, ok := openRegularFile(path, &data); ok && json.Unmarshal(data, &config) == nil {
				isObject := func(raw json.RawMessage) bool {
					return bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{"))
				}
				hasPublic := func(raw json.RawMessage) bool {
					var site struct {
						Public string `json:"public"`
					}
					return isObject(raw) && json.Unmarshal(raw, &site) == nil && site.Public != ""
				}
				var functions []json.RawMessage
				hasFunctions := isObject(config.Functions) || (json.Unmarshal(config.Functions, &functions) == nil && len(functions) > 0)
				var sites []json.RawMessage
				hasHosting := hasPublic(config.Hosting)
				if !hasHosting && json.Unmarshal(config.Hosting, &sites) == nil && len(sites) > 0 {
					hasHosting = true
					for _, site := range sites {
						if !hasPublic(site) {
							hasHosting = false
							break
						}
					}
				}
				for _, name := range []string{"functions", "pubsub", "database", "hosting", "appcheck"} {
					if isObject(config.Emulators[name]) && (name != "functions" || hasFunctions) && (name != "hosting" || hasHosting) {
						services = append(services, name)
					}
				}
			}
		}
	}
	startupTimeout := timeoutOrDefault(opts.StartupTimeout, 30*time.Second)
	reqTimeout := timeoutOrDefault(opts.RequestTimeout, 80*time.Second)

	dir, err := os.MkdirTemp("", "fireemu-go-world-*")
	if err != nil {
		return nil, err
	}
	readyFile := filepath.Join(dir, "ready.json")
	uiPort := "0"
	if opts.UI {
		uiPort = "auto"
	}
	args := []string{
		"up",
		"--project", projectID,
		"--only", strings.Join(services, ","),
		"--ready-file", readyFile,
		"--owner-stdin",
		"--log-verbosity", "quiet",
		"--firestore-port", "0",
		"--http-port", "0",
		"--storage-port", "0",
		"--functions-port", "0",
		"--eventarc-port", "0",
		"--tasks-port", "0",
		"--pubsub-port", "0",
		"--database-port", "0",
		"--logging-port", "0",
		"--hub-port", "0",
		"--ui-port", uiPort,
	}
	if opts.ConfigPath != "" {
		args = append(args, "--config", opts.ConfigPath)
	}
	if opts.FirebaseJSON != "" {
		args = append(args, "--firebase-json", opts.FirebaseJSON)
	}
	if opts.NoConfigDiscovery {
		args = append(args, "--no-config-discovery")
	}
	if opts.ImportDir != "" {
		args = append(args, "--import", opts.ImportDir)
	}
	args = append(args, clockStartArgs(opts)...)
	for _, s := range services {
		if s == "hosting" {
			args = append(args, "--hosting-port", "0")
			break
		}
	}
	args = append(args, opts.ExtraArgs...)

	cmd := exec.Command(bin, args...)
	cmd.Dir = opts.WorkDir
	cmd.Env = scrubbedAmbientEnv(nil)
	stderr := diagnostics{output: os.Stderr}
	cmd.WaitDelay = 2 * time.Second
	// WaitDelay alone cannot interrupt a copy blocked writing to the parent.
	input, writer, err := os.Pipe()
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	defer writer.Close()
	cmd.Stderr = writer
	stdin, err := cmd.StdinPipe()
	if err != nil {
		input.Close()
		_ = os.RemoveAll(dir)
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		input.Close()
		_ = stdin.Close()
		_ = os.RemoveAll(dir)
		return nil, err
	}

	writer.Close()
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		defer input.Close()
		_, _ = io.Copy(&stderr, input)
		stderr.finish()
	}()
	exited := make(chan error, 1)
	w := &World{
		ProjectID: projectID,
		client: &http.Client{
			Timeout: reqTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("redirects are refused for control requests")
			},
		},
		cmd:     cmd,
		stdin:   stdin,
		exited:  exited,
		dir:     dir,
		workDir: opts.WorkDir,
	}

	go func() {
		err := cmd.Wait()
		select {
		case <-drained:
		case <-time.After(cmd.WaitDelay):
			input.Close()
		}
		exited <- err
	}()

	deadline := time.Now().Add(startupTimeout)
	for time.Now().Before(deadline) {
		select {
		case err := <-exited:
			_ = os.RemoveAll(dir)
			return nil, fmt.Errorf("fireemu exited before ready (%v): %s", err, stderr.message())
		default:
		}
		raw, err := os.ReadFile(readyFile)
		if err == nil {
			var desc readyDescriptor
			if json.Unmarshal(raw, &desc) == nil && desc.SchemaVersion == 1 && desc.PID > 0 && desc.ControlURL != "" && desc.ControlToken != "" {
				w.controlURL = strings.TrimRight(desc.ControlURL, "/")
				w.controlToken = desc.ControlToken
				w.assertionToken = desc.AssertionToken
				w.assertHost = desc.FirestoreAssertHost
				w.Environment = desc.Environment
				w.UIURL = desc.UIURL
				w.HostingURL = desc.HostingURL
				w.Endpoints = decodeEndpoints(&desc)
				if _, err := w.Control("GET", "/health/ready", nil); err != nil {
					_ = w.Close()
					return nil, err
				}
				if err := w.Rebaseline(); err != nil {
					w.mu.Lock()
					w.baselineError = err
					w.mu.Unlock()
				}
				return w, nil
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = w.Close()
	return nil, errors.New("fireemu test world startup timed out")
}

type diagnostics struct {
	mu      sync.Mutex
	log     bytes.Buffer
	drop    bool
	pending []byte
	output  io.Writer
}

func (d *diagnostics) message() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.log.String()
}

func (d *diagnostics) matches() bool {
	return bytes.HasPrefix(d.pending, []byte("warning:")) || bytes.HasPrefix(d.pending, []byte("note:"))
}

func (d *diagnostics) Write(data []byte) (int, error) {
	d.mu.Lock()
	d.log.Write(data[:min(len(data), (1<<20)-d.log.Len())])
	d.mu.Unlock()
	n := len(data)
	for {
		line, rest, found := bytes.Cut(data, []byte("\n"))
		if !d.drop {
			head := min(len(line), max(0, 8-len(d.pending)))
			d.pending = append(d.pending, line[:head]...)
			d.drop = len(d.pending) == 8 && !d.matches()
			if !d.drop {
				line = line[head:]
				d.pending = append(d.pending, line[:min(len(line), (128<<10)-len(d.pending))]...)
			}
		}
		if !found {
			return n, nil
		}
		d.finish()
		data = rest
	}
}

func (d *diagnostics) finish() {
	if d.matches() {
		_, _ = d.output.Write(append(d.pending, '\n'))
	}
	d.drop = false
	d.pending = d.pending[:0]
}

func parseEndpoint(raw string) Endpoint {
	target := raw
	if !strings.Contains(target, "://") {
		target = "http://" + target
	}
	u, err := url.Parse(target)
	if err != nil {
		return Endpoint{URL: raw}
	}
	port, _ := strconv.Atoi(u.Port())
	return Endpoint{Host: u.Hostname(), Port: port, URL: fmt.Sprintf("%s://%s", u.Scheme, u.Host)}
}

func decodeEndpoints(desc *readyDescriptor) map[string]Endpoint {
	out := map[string]Endpoint{"control": parseEndpoint(desc.ControlURL)}
	for svc, envKey := range endpointEnvVars {
		if val := desc.Environment[envKey]; val != "" {
			out[svc] = parseEndpoint(val)
		}
	}
	if desc.HostingURL != "" {
		out["hosting"] = parseEndpoint(desc.HostingURL)
	}
	return out
}

// Control invokes the fireemu Control REST API and decodes the JSON response.
func (w *World) Control(method, path string, body any) (map[string]any, error) {
	return w.control(context.Background(), method, path, body, w.client.Timeout)
}

func (w *World) isClosed() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.closed
}

// control sends one control request with the given HTTP timeout.
func (w *World) control(ctx context.Context, method, path string, body any, timeout time.Duration) (map[string]any, error) {
	if w.isClosed() || (w.parent != nil && w.parent.isClosed()) {
		return nil, errors.New("fireemu world is closed")
	}
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") {
		return nil, fmt.Errorf("control path must be a relative path starting with '/': %q", path)
	}
	baseURL, err := url.Parse(w.controlURL)
	if err != nil {
		return nil, err
	}
	targetURL, err := baseURL.Parse(path)
	if err != nil {
		return nil, err
	}
	if targetURL.Scheme != baseURL.Scheme || targetURL.Host != baseURL.Host {
		return nil, fmt.Errorf("control path resolves outside control origin: %q", path)
	}
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL.String(), reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+w.controlToken)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := *w.client
	client.Timeout = timeout
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	// tmt:ignore[threshold@21:resp.StatusCode < 199] net/http's transport never returns a 1xx response other than 101, so 199 is unreachable through the client
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("control %s %s returned %d: %s", method, path, resp.StatusCode, string(raw))
	}
	if len(raw) == 0 {
		return nil, nil
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// scrubbedAmbientEnv returns os.Environ() with managed emulator variables (and any keys
// present in overrides) removed, then appends overrides.
func scrubbedAmbientEnv(overrides map[string]string) []string {
	ambient := os.Environ()
	env := make([]string, 0, len(ambient)+len(overrides))
	for _, entry := range ambient {
		key, _, _ := strings.Cut(entry, "=")
		if _, managed := managedEnvVars[key]; managed {
			continue
		}
		if _, inOverride := overrides[key]; inOverride {
			continue
		}
		env = append(env, entry)
	}
	for k, v := range overrides {
		env = append(env, k+"="+v)
	}
	return env
}

// DatabaseEmulatorHost returns the Admin Go v4 RTDB host including the namespace,
// or an empty string when Database is disabled. Its URI parser needs a named host.
func (w *World) DatabaseEmulatorHost() string {
	host := w.Environment["FIREBASE_DATABASE_EMULATOR_HOST"]
	if host == "" {
		return ""
	}
	if port, ok := strings.CutPrefix(host, "127.0.0.1:"); ok {
		host = "localhost:" + port
	} else if port, ok := strings.CutPrefix(host, "[::1]:"); ok {
		host = "localhost:" + port
	}
	return host + "?ns=" + url.QueryEscape(w.ProjectID+"-default-rtdb")
}

// SetEnv applies this world's emulator environment variables to tb using tb.Setenv (preserving
// Go's parallel test guard and automatic restoration), clearing managed routing variables for
// unselected services.
func (w *World) SetEnv(tb testing.TB) {
	tb.Helper()
	seen := make(map[string]struct{}, len(managedEnvVars)+len(w.Environment))
	for k := range managedEnvVars {
		seen[k] = struct{}{}
	}
	for k := range w.Environment {
		seen[k] = struct{}{}
	}
	for k := range seen {
		if next, inWorld := w.Environment[k]; inWorld {
			tb.Setenv(k, next)
		} else if _, ok := os.LookupEnv(k); ok {
			// Register key with tb.Setenv first to enforce t.Parallel() checks and restore on cleanup.
			tb.Setenv(k, "")
			_ = os.Unsetenv(k)
		}
	}
}

// Run executes a subprocess with this world's emulator environment variables injected,
// scrubbing inherited emulator routing variables for unselected services.
func (w *World) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if w.isClosed() || (w.parent != nil && w.parent.isClosed()) {
		return nil, errors.New("fireemu world is closed")
	}
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = w.workDir
	cmd.Env = scrubbedAmbientEnv(w.Environment)
	return cmd.CombinedOutput()
}

func (w *World) request(ctx context.Context, method, path string, body any) (map[string]any, error) {
	return w.control(ctx, method, path, body, w.client.Timeout)
}

// AwaitIdle waits until scheduled/background Functions work settles.
func (w *World) AwaitIdle(scope string, timeoutSeconds int) (map[string]any, error) {
	return w.AwaitIdleWithOptions(scope, timeoutSeconds, AwaitIdleOptions{})
}

// AwaitIdleOptions controls failure reporting during a wait.
type AwaitIdleOptions struct {
	FailOnError bool
}

// AwaitIdleWithOptions optionally reports new dead letters and task failures.
func (w *World) AwaitIdleWithOptions(scope string, timeoutSeconds int, opts AwaitIdleOptions) (map[string]any, error) {
	return w.awaitIdle(context.Background(), scope, timeoutSeconds, opts)
}

func failureCounts(status map[string]any) (float64, float64) {
	events, _ := status["deadLettered"].(float64)
	tasks, _ := status["tasks"].(map[string]any)
	failed, _ := tasks["failedTotal"].(float64)
	return events, failed
}

func (w *World) awaitIdle(ctx context.Context, scope string, timeoutSeconds int, opts AwaitIdleOptions) (map[string]any, error) {
	if scope == "" {
		scope = "runnable"
	}
	if scope != "runnable" && scope != "all" {
		return nil, fmt.Errorf("scope must be 'runnable' or 'all', got %q", scope)
	}
	if timeoutSeconds < 0 || timeoutSeconds > 600 {
		return nil, fmt.Errorf("timeoutSeconds must be between 0 and 600, got %d", timeoutSeconds)
	}
	const path = "/v1/sessions/default/functions"
	_, functions := w.Endpoints["functions"]
	check := opts.FailOnError && functions
	w.mu.Lock()
	epoch := w.failureEpoch
	w.mu.Unlock()
	idle, err := w.control(ctx, "POST", "/v1/sessions/default:awaitIdle", map[string]any{
		"scope":          scope,
		"timeoutSeconds": timeoutSeconds,
	}, awaitIdleRequestTimeout(w.client.Timeout, timeoutSeconds))
	if err != nil || !functions {
		return idle, err
	}
	after, ok := idle["status"].(map[string]any)
	if !ok && !check {
		return idle, nil
	}
	var idleEvents float64
	if !ok {
		after, err = w.request(ctx, "GET", path, nil)
		if err != nil {
			return nil, err
		}
		idleEvents, _ = failureCounts(idle)
	}
	endEvents, endTasks := failureCounts(after)
	w.mu.Lock()
	if epoch != w.failureEpoch {
		w.mu.Unlock()
		return idle, nil
	}
	current, present := after["epoch"].(float64)
	newer := present && w.checkedEpoch != nil && current > *w.checkedEpoch
	if present && w.checkedEpoch != nil && current < *w.checkedEpoch {
		w.mu.Unlock()
		return idle, nil
	}
	if check && after["restartPaused"] == true {
		w.mu.Unlock()
		return nil, errors.New("Functions runner unavailable during AwaitIdle (restartPaused: true)")
	}
	if present {
		if newer {
			w.checkedTasks = 0
		}
		w.checkedEpoch = &current
	}
	endEvents = max(endEvents, idleEvents)
	if after["deadLettered"] == nil && (ok || idle["deadLettered"] == nil) {
		endEvents = w.checkedEvents
	}
	tasks, _ := after["tasks"].(map[string]any)
	if tasks["failedTotal"] == nil {
		endTasks = w.checkedTasks
	}
	if (newer || !present) && endEvents < w.checkedEvents {
		w.checkedEvents = 0
	}
	if !present && endTasks < w.checkedTasks {
		w.checkedTasks = 0
	}
	newEvents, newTasks := endEvents-w.checkedEvents, endTasks-w.checkedTasks
	w.checkedEvents, w.checkedTasks = max(w.checkedEvents, endEvents), max(w.checkedTasks, endTasks)
	w.mu.Unlock()
	if check && (newEvents > 0 || newTasks > 0) {
		return nil, fmt.Errorf("background functions failed during AwaitIdle: %.0f dead-lettered event(s), %.0f failed task(s)", max(newEvents, 0), max(newTasks, 0))
	}
	return idle, nil
}

// ResetState rewinds in-memory emulator state and virtual clock to the startup baseline.
func (w *World) ResetState() error {
	return w.resetState(context.Background())
}

func (w *World) resetState(ctx context.Context) error {
	w.mu.Lock()
	hasBaseline, baselineError := w.hasBaseline, w.baselineError
	w.mu.Unlock()
	if !hasBaseline {
		if baselineError != nil {
			return fmt.Errorf("fireemu World cannot ResetState: startup baseline snapshot was not captured: %w", baselineError)
		}
		return errors.New("fireemu World cannot ResetState: startup baseline snapshot was not captured")
	}
	return w.restore(ctx, baselineSnapshot)
}

// Rebaseline atomically recaptures the startup baseline snapshot after suite-level setup.
func (w *World) Rebaseline() error {
	return w.rebaseline(context.Background())
}

func (w *World) rebaseline(ctx context.Context) error {
	if _, err := w.request(ctx, "POST", "/v1/sessions/default/snapshots", map[string]any{"name": baselineSnapshot}); err != nil {
		return err
	}
	w.mu.Lock()
	w.hasBaseline = true
	w.baselineError = nil
	w.mu.Unlock()
	return nil
}

// Checkpoint captures a named in-memory snapshot (auto-named when empty) and returns its name.
func (w *World) Checkpoint(name string) (string, error) {
	return w.checkpoint(context.Background(), name)
}

func (w *World) checkpoint(ctx context.Context, name string) (string, error) {
	if name == "" {
		var suffix [4]byte
		_, _ = rand.Read(suffix[:])
		w.mu.Lock()
		w.checkpointSeq++
		name = fmt.Sprintf("cp-%d-%s", w.checkpointSeq, hex.EncodeToString(suffix[:]))
		w.mu.Unlock()
	}
	if name == baselineSnapshot {
		return "", errors.New("checkpoint name is reserved")
	}
	if _, err := w.request(ctx, "POST", "/v1/sessions/default/snapshots", map[string]any{"name": name}); err != nil {
		return "", err
	}
	return name, nil
}

func snapshotSegment(name string) string {
	if name == "." || name == ".." {
		return strings.Repeat("%2E", len(name))
	}
	return strings.ReplaceAll(url.PathEscape(name), ":", "%3A")
}

// Restore rewinds emulator state to a previously captured checkpoint.
func (w *World) Restore(name string) error {
	return w.restore(context.Background(), name)
}

func (w *World) restore(ctx context.Context, name string) error {
	if name == "" {
		return errors.New("checkpoint name must be non-empty")
	}
	_, err := w.request(ctx, "POST", "/v1/sessions/default/snapshots/"+snapshotSegment(name)+":restore", map[string]any{"waitForFunctions": true})
	if err == nil {
		w.mu.Lock()
		w.failureEpoch++
		w.checkedEpoch = nil
		w.checkedEvents, w.checkedTasks = 0, 0
		w.mu.Unlock()
	}
	return err
}

// DeleteCheckpoint removes a named checkpoint to free session snapshot budget.
func (w *World) DeleteCheckpoint(name string) error {
	return w.deleteCheckpoint(context.Background(), name)
}

func (w *World) deleteCheckpoint(ctx context.Context, name string) error {
	if name == "" || name == baselineSnapshot {
		return errors.New("checkpoint name must be non-empty and non-reserved")
	}
	_, err := w.request(ctx, "DELETE", "/v1/sessions/default/snapshots/"+snapshotSegment(name), nil)
	return err
}

// ClockGet returns the default session's current clock state.
func (w *World) ClockGet() (map[string]any, error) {
	return w.clockGet(context.Background())
}

func (w *World) clockGet(ctx context.Context) (map[string]any, error) {
	return w.request(ctx, "GET", "/v1/sessions/default", nil)
}

// ClockFreeze freezes the virtual clock.
func (w *World) ClockFreeze() (map[string]any, error) {
	return w.clockFreeze(context.Background())
}

func (w *World) clockFreeze(ctx context.Context) (map[string]any, error) {
	return w.request(ctx, "POST", "/v1/sessions/default/clock:freeze", map[string]any{})
}

// ClockResume resumes the virtual clock.
func (w *World) ClockResume() (map[string]any, error) {
	return w.clockResume(context.Background())
}

func (w *World) clockResume(ctx context.Context) (map[string]any, error) {
	return w.request(ctx, "POST", "/v1/sessions/default/clock:resume", map[string]any{})
}

// ClockSet sets the virtual clock to an RFC3339 instant.
func (w *World) ClockSet(instant string, allowBackwards bool) (map[string]any, error) {
	return w.clockSet(context.Background(), instant, allowBackwards)
}

func (w *World) clockSet(ctx context.Context, instant string, allowBackwards bool) (map[string]any, error) {
	return w.request(ctx, "POST", "/v1/sessions/default/clock:set", map[string]any{
		"instant":        instant,
		"allowBackwards": allowBackwards,
	})
}

// ClockAdvance advances the virtual clock by d.
func (w *World) ClockAdvance(d time.Duration) (map[string]any, error) {
	return w.clockAdvance(context.Background(), d)
}

func (w *World) clockAdvance(ctx context.Context, d time.Duration) (map[string]any, error) {
	return w.request(ctx, "POST", "/v1/sessions/default/clock:advance", map[string]any{"millis": d.Milliseconds()})
}

// ClockAdvanceTo advances the virtual clock forward to an RFC3339 instant.
func (w *World) ClockAdvanceTo(instant string) (map[string]any, error) {
	return w.clockAdvanceTo(context.Background(), instant)
}

func (w *World) clockAdvanceTo(ctx context.Context, instant string) (map[string]any, error) {
	return w.request(ctx, "POST", "/v1/sessions/default/clock:advanceTo", map[string]any{"instant": instant})
}

// ClockRunDue runs up to budget due virtual timers in the Functions runner (1..10000).
func (w *World) ClockRunDue(budget int) (map[string]any, error) {
	return w.clockRunDue(context.Background(), budget)
}

func (w *World) clockRunDue(ctx context.Context, budget int) (map[string]any, error) {
	if budget < 1 || budget > 10000 {
		return nil, fmt.Errorf("budget must be between 1 and 10000, got %d", budget)
	}
	return w.request(ctx, "POST", "/v1/sessions/default/clock:runDue", map[string]any{"budget": budget})
}

// Close shuts down the fireemu daemon and deletes its temporary directory.
func (w *World) Close() error {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return nil
	}
	w.closed = true
	w.mu.Unlock()

	if w.stdin != nil {
		_ = w.stdin.Close()
	}
	if w.cmd != nil && w.cmd.Process != nil {
		_ = w.cmd.Process.Signal(os.Interrupt)
		select {
		case <-w.exited:
		case <-time.After(5 * time.Second):
			_ = w.cmd.Process.Kill()
			<-w.exited
		}
	}
	return os.RemoveAll(w.dir)
}

// timeoutOrDefault is the configured timeout, or fallback when none (zero or negative) was set.
func timeoutOrDefault(configured, fallback time.Duration) time.Duration {
	if configured <= 0 {
		return fallback
	}
	return configured
}

// OwnerCredentials authenticates as the emulator owner. Use only with a local emulator.
type OwnerCredentials struct{}

// GetRequestMetadata attaches the owner token to each RPC.
func (OwnerCredentials) GetRequestMetadata(context.Context, ...string) (map[string]string, error) {
	return map[string]string{"authorization": "Bearer owner"}, nil
}

// RequireTransportSecurity permits plaintext emulator connections.
func (OwnerCredentials) RequireTransportSecurity() bool { return false }

// FirestoreAssertAddress returns the dedicated read-only host:port, or "" when disabled.
func (w *World) FirestoreAssertAddress() string { return w.assertHost }

// WithFirestoreAssertionBypass scopes read-only metadata to one context.
// Use it only with this world's main Firestore emulator endpoint.
func (w *World) WithFirestoreAssertionBypass(ctx context.Context) (context.Context, error) {
	const key = "x-fireemu-assertion-token"
	if host := os.Getenv("FIRESTORE_EMULATOR_HOST"); host != "" && host != w.Environment["FIRESTORE_EMULATOR_HOST"] {
		return nil, errors.New("fireemu: FIRESTORE_EMULATOR_HOST conflicts with this world's main Firestore endpoint")
	}
	if w.assertionToken == "" {
		return nil, errors.New("fireemu: Firestore assertion metadata is unavailable")
	}
	md, _ := metadata.FromOutgoingContext(ctx)
	if len(md.Get(key)) != 0 {
		return nil, errors.New("fireemu: duplicate Firestore assertion metadata")
	}
	return metadata.AppendToOutgoingContext(ctx, key, w.assertionToken), nil
}

// FirestoreClientOptions returns options for firestore.NewClient(ctx, w.ProjectID, opts...).
// Leave FIRESTORE_EMULATOR_HOST unset so the Firestore SDK uses this world's endpoint.
func (w *World) FirestoreClientOptions() ([]option.ClientOption, error) {
	host := w.Environment["FIRESTORE_EMULATOR_HOST"]
	if host == "" {
		return nil, errors.New("fireemu: Firestore is not running in this world")
	}
	return []option.ClientOption{
		option.WithEndpoint(host),
		option.WithoutAuthentication(),
		option.WithGRPCDialOption(grpc.WithTransportCredentials(insecure.NewCredentials())),
		option.WithGRPCDialOption(grpc.WithPerRPCCredentials(OwnerCredentials{})),
	}, nil
}
