package fireemu_test

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fireemu/fireemu/sdks/go/fireemu"
	gtransport "google.golang.org/api/transport/grpc"
	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
)

func buildMockDaemon(t *testing.T, controlURL string, argsLog string) string {
	t.Helper()
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("requires POSIX shell for mock daemon")
	}
	dir := t.TempDir()
	mockBin := filepath.Join(dir, "fireemu")
	descTemplate, _ := json.Marshal(map[string]any{
		"schemaVersion": 1,
		"pid":           0,
		"projectId":     "demo-mock",
		"controlUrl":    controlURL,
		"controlToken":  "mock-token",
		"environment": map[string]string{
			"FIRESTORE_EMULATOR_HOST": "127.0.0.1:18081",
			"GCLOUD_PROJECT":          "demo-mock",
		},
	})
	script := "#!/bin/sh\n" +
		"printf '%s\\n' \"$@\" > '" + argsLog + "'\n" +
		"ready=\"\"\n" +
		"while [ $# -gt 0 ]; do\n" +
		"  if [ \"$1\" = \"--ready-file\" ]; then ready=\"$2\"; shift 2; continue; fi\n" +
		"  shift\n" +
		"done\n" +
		"printf '%s' '" + strings.ReplaceAll(string(descTemplate), `"pid":0`, `"pid":'$$'`) + "' > \"$ready\"\n" +
		"cat >/dev/null\n"
	if err := os.WriteFile(mockBin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return mockBin
}

func TestWorldMockDaemonParityAndBoundaries(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.Method+" "+r.URL.EscapedPath())
		mu.Unlock()
		if strings.HasPrefix(r.URL.Path, "/status/") {
			code, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/status/"))
			w.WriteHeader(code)
			if code == 204 {
				return
			}
			_, _ = w.Write([]byte(`{"code":` + strconv.Itoa(code) + `}`))
			return
		}
		if r.URL.Path == "/empty" {
			w.WriteHeader(200)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"idle":true}`))
	}))
	defer srv.Close()

	const config = `{"hosting":{"public":"public"},"emulators":{"database":{},"pubsub":{},"hosting":{},"ui":{}}}`
	for _, tc := range []struct {
		input    string
		services []string
		want     string
	}{
		{`{"emulators":{"hosting":{"port":5000},"database":null}}`, nil, "auth,firestore,storage"},
		{`{"emulators":{"hosting":{"port":5000},"database":false}}`, nil, "auth,firestore,storage"},
		{`{"emulators":{"hosting":{"port":5000},"database":[]}}`, nil, "auth,firestore,storage"},
		{`{"hosting":{"source":"."},"emulators":{"hosting":{"port":5000}}}`, nil, "auth,firestore,storage"},
		{`{"hosting":{},"emulators":{"hosting":{"port":5000}}}`, nil, "auth,firestore,storage"},
		{`{"hosting":[{"public":"a"},{"source":"."}],"emulators":{"hosting":{"port":5000}}}`, nil, "auth,firestore,storage"},
		{`{"emulators":{"functions":{}}}`, nil, "auth,firestore,storage"},
		{`{"functions":[],"emulators":{"functions":{}}}`, nil, "auth,firestore,storage"},
		{`{"functions":{},"emulators":{"functions":{}}}`, nil, "auth,firestore,storage,functions"},
		{`{"functions":[{}],"emulators":{"functions":{}}}`, nil, "auth,firestore,storage,functions"},
		{config, nil, "auth,firestore,storage,pubsub,database,hosting"},
		{config, []string{"auth"}, "auth"},
		{config, []string{}, "auth,firestore,storage"},
		{"{", nil, "auth,firestore,storage"},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "firebase.json"), []byte(tc.input), 0600); err != nil {
			t.Fatal(err)
		}
		log := filepath.Join(dir, "args")
		fireemu.Start(t, fireemu.Options{BinaryPath: buildMockDaemon(t, srv.URL, log), WorkDir: dir, FirebaseJSON: "firebase.json", Services: tc.services})
		if args, err := os.ReadFile(log); err != nil || !strings.Contains(string(args), "--only\n"+tc.want+"\n") {
			t.Fatalf("want %s, got %s (%v)", tc.want, args, err)
		}
	}

	for _, opts := range []fireemu.Options{{}, {NoConfigDiscovery: true}, {ConfigPath: "custom.json"}} {
		opts.WorkDir = t.TempDir()
		log := filepath.Join(opts.WorkDir, "args")
		opts.BinaryPath = buildMockDaemon(t, srv.URL, log)
		if err := os.WriteFile(filepath.Join(opts.WorkDir, "firebase.json"), []byte(config), 0600); err != nil {
			t.Fatal(err)
		}
		fireemu.Start(t, opts)
		args, err := os.ReadFile(log)
		if err != nil || strings.Contains(string(args), ",pubsub") != (!opts.NoConfigDiscovery && opts.ConfigPath == "") {
			t.Fatalf("unexpected discovery: %s (%v)", args, err)
		}
	}

	// 1. Default services (nil) and explicit positive timeouts
	argsDefault := filepath.Join(t.TempDir(), "args-default.txt")
	mockBinDefault := buildMockDaemon(t, srv.URL, argsDefault)
	wDefault := fireemu.Start(t, fireemu.Options{
		BinaryPath:     mockBinDefault,
		StartupTimeout: 5 * time.Second,
		RequestTimeout: 5 * time.Second,
	})
	rawArgs, err := os.ReadFile(argsDefault)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawArgs), "auth,firestore,storage") {
		t.Fatalf("expected default services auth,firestore,storage, got:\n%s", string(rawArgs))
	}
	if !strings.Contains(string(rawArgs), "--clock-start\n2026-01-01T00:00:00Z") {
		t.Fatalf("expected default pinned --clock-start, got:\n%s", string(rawArgs))
	}
	if err := wDefault.Restore("a b/:restore"); err != nil {
		t.Fatal(err)
	}
	if err := wDefault.DeleteCheckpoint("a b/:restore"); err != nil {
		t.Fatal(err)
	}
	_ = wDefault.Close()

	// 2. Explicit services, ClockStart, Rebaseline, Run, SetEnv, and boundary values
	argsExplicit := filepath.Join(t.TempDir(), "args-explicit.txt")
	mockBin := buildMockDaemon(t, srv.URL, argsExplicit)
	world := fireemu.Start(t, fireemu.Options{
		BinaryPath:        mockBin,
		ProjectID:         "demo-mock",
		Services:          []string{"firestore"},
		ClockStart:        "2026-01-31T23:59:00Z",
		NoConfigDiscovery: true,
	})
	if world.Endpoints["firestore"].Port != 18081 {
		t.Fatalf("expected firestore port 18081, got %d", world.Endpoints["firestore"].Port)
	}
	rawExplicit, _ := os.ReadFile(argsExplicit)
	if strings.Contains(string(rawExplicit), "auth,firestore,storage") {
		t.Fatalf("explicit services should not be overwritten by defaults:\n%s", string(rawExplicit))
	}
	if !strings.Contains(string(rawExplicit), "--clock-start\n2026-01-31T23:59:00Z") {
		t.Fatalf("expected explicit --clock-start, got:\n%s", string(rawExplicit))
	}

	world.SetEnv(t)
	if got := os.Getenv("FIRESTORE_EMULATOR_HOST"); got != "127.0.0.1:18081" {
		t.Fatalf("SetEnv did not apply FIRESTORE_EMULATOR_HOST: got %q", got)
	}

	if err := world.Rebaseline(); err != nil {
		t.Fatalf("Rebaseline: %v", err)
	}

	// HTTP status code boundaries: 200 (ok), 204/empty (nil), 299 (ok), 300 (err)
	if res, err := world.Control("GET", "/status/200", nil); err != nil || res["code"] != float64(200) {
		t.Fatalf("expected HTTP 200 decoded body, got res=%v err=%v", res, err)
	}
	if res, err := world.Control("GET", "/empty", nil); err != nil || res != nil {
		t.Fatalf("expected nil map for empty 200 body, got res=%v err=%v", res, err)
	}
	if res, err := world.Control("GET", "/status/299", nil); err != nil || res["code"] != float64(299) {
		t.Fatalf("expected HTTP 299 decoded body, got res=%v err=%v", res, err)
	}
	if _, err := world.Control("GET", "/status/300", nil); err == nil {
		t.Fatalf("expected error for HTTP 300")
	}

	// ClockRunDue boundaries: 0 (err), 1 (ok), 10000 (ok), 10001 (err)
	if _, err := world.ClockRunDue(0); err == nil {
		t.Fatalf("expected error for budget=0")
	}
	if res, err := world.ClockRunDue(1); err != nil || res["ok"] != true {
		t.Fatalf("ClockRunDue(1): res=%v err=%v", res, err)
	}
	if res, err := world.ClockRunDue(10000); err != nil || res["ok"] != true {
		t.Fatalf("ClockRunDue(10000): res=%v err=%v", res, err)
	}
	if _, err := world.ClockRunDue(10001); err == nil {
		t.Fatalf("expected error for budget=10001")
	}

	// AwaitIdle boundaries: -1 (err), 0 (ok), 600 (ok), 601 (err), invalid scope (err)
	if _, err := world.AwaitIdle("runnable", -1); err == nil {
		t.Fatalf("expected error for timeoutSeconds=-1")
	}
	if res, err := world.AwaitIdle("runnable", 0); err != nil || res["idle"] != true {
		t.Fatalf("AwaitIdle(0): res=%v err=%v", res, err)
	}
	if res, err := world.AwaitIdle("all", 600); err != nil || res["idle"] != true {
		t.Fatalf("AwaitIdle(600): res=%v err=%v", res, err)
	}
	if _, err := world.AwaitIdle("runnable", 601); err == nil {
		t.Fatalf("expected error for timeoutSeconds=601")
	}
	if _, err := world.AwaitIdle("bad", 10); err == nil {
		t.Fatalf("expected error for invalid scope")
	}

	if _, err := world.ClockAdvance(5 * time.Second); err != nil {
		t.Fatalf("ClockAdvance: %v", err)
	}
	// FF-2: outer Auth route must be scrubbed by SetEnv and Run while ordinary vars remain
	t.Setenv("FIREBASE_AUTH_EMULATOR_HOST", "127.0.0.1:19099")
	t.Setenv("APP_CUSTOM_SETTING", "keep-go")

	out, err := world.Run(context.Background(), "/bin/sh", "-c", "printf '%s|%s|%s' \"$FIRESTORE_EMULATOR_HOST\" \"${FIREBASE_AUTH_EMULATOR_HOST:-UNSET}\" \"$APP_CUSTOM_SETTING\"")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if string(out) != "127.0.0.1:18081|UNSET|keep-go" {
		t.Fatalf("Run env mismatch: got %q", string(out))
	}

	t.Run("SetEnvScrubsAndRestores", func(t *testing.T) {
		world.SetEnv(t)
		if got := os.Getenv("FIRESTORE_EMULATOR_HOST"); got != "127.0.0.1:18081" {
			t.Fatalf("SetEnv did not apply FIRESTORE_EMULATOR_HOST: got %q", got)
		}
		if _, exists := os.LookupEnv("FIREBASE_AUTH_EMULATOR_HOST"); exists {
			t.Fatalf("SetEnv should scrub unselected FIREBASE_AUTH_EMULATOR_HOST")
		}
		if got := os.Getenv("APP_CUSTOM_SETTING"); got != "keep-go" {
			t.Fatalf("SetEnv should preserve APP_CUSTOM_SETTING: got %q", got)
		}
	})
	if got := os.Getenv("FIREBASE_AUTH_EMULATOR_HOST"); got != "127.0.0.1:19099" {
		t.Fatalf("SetEnv cleanup did not restore FIREBASE_AUTH_EMULATOR_HOST: got %q", got)
	}

	// FF-1: launcher wrapper whose child daemon writes a different PID must be accepted
	launcherPath := filepath.Join(t.TempDir(), "launcher-fireemu")
	if err := os.WriteFile(launcherPath, []byte("#!/bin/sh\n\""+mockBin+"\" \"$@\"\n"), 0o755); err != nil {
		t.Fatalf("write launcher: %v", err)
	}
	wLauncher, err := fireemu.New(fireemu.Options{
		BinaryPath: launcherPath,
		ProjectID:  "demo-launcher",
		Services:   []string{"firestore"},
	})
	if err != nil {
		t.Fatalf("New via launcher wrapper: %v", err)
	}
	if err := wLauncher.Close(); err != nil {
		t.Fatalf("Close launcher world: %v", err)
	}

	mu.Lock()
	joined := strings.Join(paths, "\n")
	for _, want := range []string{"POST /v1/sessions/default/snapshots/a%20b%2F%3Arestore:restore", "DELETE /v1/sessions/default/snapshots/a%20b%2F%3Arestore"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %s in %s", want, joined)
		}
	}
	mu.Unlock()
	for _, want := range []string{
		"POST /v1/sessions/default/clock:runDue",
		"POST /v1/sessions/default:awaitIdle",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected control call %q in:\n%s", want, joined)
		}
	}
}

func TestAwaitIdleOutlivesRequestTimeout(t *testing.T) {
	var mu sync.Mutex
	var awaitBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ":awaitIdle") {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			awaitBody = body
			mu.Unlock()
		}
		// Hold the answer as the daemon does while work is outstanding.
		if strings.HasSuffix(r.URL.Path, ":awaitIdle") || r.URL.Path == "/v1/slow" {
			time.Sleep(2 * time.Second)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"idle":true}`))
	}))
	defer srv.Close()
	argsLog := filepath.Join(t.TempDir(), "args.txt")
	world := fireemu.Start(t, fireemu.Options{
		BinaryPath:        buildMockDaemon(t, srv.URL, argsLog),
		Services:          []string{"firestore"},
		NoConfigDiscovery: true,
		RequestTimeout:    time.Second,
	})
	// The daemon answers a little after its own timeoutSeconds; the request must outlast both.
	res, err := world.AwaitIdle("all", 1)
	if err != nil || res["idle"] != true {
		t.Fatalf("AwaitIdle(1) with a 1 s request timeout: res=%v err=%v", res, err)
	}
	mu.Lock()
	sent := awaitBody
	mu.Unlock()
	if sent["scope"] != "all" || sent["timeoutSeconds"] != float64(1) {
		t.Fatalf("awaitIdle body = %v, want scope all and timeoutSeconds 1", sent)
	}
	// Every other control request keeps RequestTimeout.
	if _, err := world.Control("GET", "/v1/slow", nil); err == nil {
		t.Fatal("a control request slower than RequestTimeout must time out")
	}
}

func TestDiscoveredConfigSuppressesTheDefaultClock(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	for _, hasToml := range []bool{false, true} {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if hasToml {
			if err := os.WriteFile(filepath.Join(dir, "fireemu.toml"), []byte("schemaVersion = 1\n\n[daemon]\nclockStart = \"2030-06-01T00:00:00Z\"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		argsLog := filepath.Join(t.TempDir(), "args.txt")
		world := fireemu.Start(t, fireemu.Options{
			BinaryPath: buildMockDaemon(t, srv.URL, argsLog),
			Services:   []string{"firestore"},
			WorkDir:    dir,
		})
		raw, err := os.ReadFile(argsLog)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(string(raw), "--clock-start\n"); got == hasToml {
			t.Fatalf("fireemu.toml present=%v: --clock-start passed=%v in:\n%s", hasToml, got, raw)
		}
		_ = world.Close()
	}
}

func TestFirestoreClientOptions(t *testing.T) {
	if _, err := (&fireemu.World{}).FirestoreClientOptions(); err == nil {
		t.Fatal("missing Firestore endpoint accepted")
	}
	for _, name := range []string{"first", "second"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			before := os.Getenv("FIRESTORE_EMULATOR_HOST")
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			server := grpc.NewServer(grpc.UnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
				if got := metadata.ValueFromIncomingContext(ctx, "authorization"); len(got) != 1 || got[0] != "Bearer owner" {
					t.Errorf("authorization = %v", got)
				}
				return handler(ctx, req)
			}))
			probe := health.NewServer()
			probe.SetServingStatus(name, healthpb.HealthCheckResponse_SERVING)
			healthpb.RegisterHealthServer(server, probe)
			go server.Serve(listener)
			defer server.Stop()
			w := fireemu.World{Environment: map[string]string{"FIRESTORE_EMULATOR_HOST": listener.Addr().String()}}
			opts, err := w.FirestoreClientOptions()
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, err := gtransport.Dial(ctx, opts...)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if _, err := healthpb.NewHealthClient(conn).Check(ctx, &healthpb.HealthCheckRequest{Service: name}); err != nil {
				t.Fatal(err)
			}
			if os.Getenv("FIRESTORE_EMULATOR_HOST") != before {
				t.Fatal("changed FIRESTORE_EMULATOR_HOST")
			}
		})
	}
}

func TestAwaitIdlePausedRunner(t *testing.T) {
	statuses := make(chan map[string]any, 4)
	statuses <- map[string]any{"runnerAlive": false, "restartPaused": false}
	statuses <- map[string]any{"runnerAlive": false, "restartPaused": true}
	statuses <- map[string]any{"runnerAlive": false, "restartPaused": true, "deadLettered": 1}
	statuses <- map[string]any{"runnerAlive": false, "restartPaused": false, "deadLettered": 1}
	close(statuses)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, ":awaitIdle") {
			json.NewEncoder(w).Encode(map[string]any{})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"idle": true, "status": <-statuses})
	}))
	defer srv.Close()
	world := fireemu.Start(t, fireemu.Options{BinaryPath: buildMockDaemon(t, srv.URL, filepath.Join(t.TempDir(), "args")), NoConfigDiscovery: true})
	world.Endpoints["functions"] = fireemu.Endpoint{}
	if _, err := world.AwaitIdleWithOptions("", 0, fireemu.AwaitIdleOptions{FailOnError: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := world.AwaitIdle("", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := world.AwaitIdleWithOptions("", 0, fireemu.AwaitIdleOptions{FailOnError: true}); err == nil || !strings.Contains(err.Error(), "runner unavailable") {
		t.Fatalf("expected unavailable runner, got %v", err)
	}
	if _, err := world.AwaitIdleWithOptions("", 0, fireemu.AwaitIdleOptions{FailOnError: true}); err == nil || !strings.Contains(err.Error(), "1 dead-lettered") {
		t.Fatalf("expected retained failure, got %v", err)
	}
}

func TestAwaitIdleFailures(t *testing.T) {
	var calls int
	// Already failed, unchanged, new event, new task, idle-only dead letter.
	counts := [][2]int{{2, 5}, {2, 5}, {3, 5}, {3, 6}, {3, 6}, {4, 6}, {4, 1}}
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if strings.HasSuffix(r.URL.Path, "/functions") {
			var pair [2]int
			if calls < len(counts) {
				pair = counts[calls]
			} // Later GETs simulate a restore to zero.
			calls++
			json.NewEncoder(w).Encode(map[string]any{"epoch": calls / 6, "deadLettered": pair[0], "tasks": map[string]int{"failedTotal": pair[1]}})
			return
		}
		idle := map[string]any{"idle": true}
		if calls == 4 {
			idle["deadLettered"] = 4
		}
		if calls == len(counts) {
			idle["status"] = map[string]any{"deadLettered": 1, "tasks": map[string]int{"failedTotal": 1}}
		}
		json.NewEncoder(w).Encode(idle)
	}))
	defer srv.Close()
	world := fireemu.Start(t, fireemu.Options{BinaryPath: buildMockDaemon(t, srv.URL, filepath.Join(t.TempDir(), "args")), NoConfigDiscovery: true})
	world.Endpoints["functions"] = fireemu.Endpoint{}
	if _, err := world.AwaitIdle("", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := world.AwaitIdleWithOptions("", 0, fireemu.AwaitIdleOptions{}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if calls != 0 {
		t.Error("unexpected status requests")
	}
	mu.Unlock()
	for _, want := range []string{"2 dead-lettered", "", "1 dead-lettered", "1 failed task", "1 dead-lettered", "0 dead-lettered event(s), 6 failed task", ""} {
		_, err := world.AwaitIdleWithOptions("", 0, fireemu.AwaitIdleOptions{FailOnError: true})
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Fatalf("want %q, got %v", want, err)
		}
	}
	for _, reset := range []func() error{world.ResetState, func() error { return world.Restore("saved") }} {
		if err := reset(); err != nil {
			t.Fatal(err)
		}
		if _, err := world.AwaitIdleWithOptions("", 0, fireemu.AwaitIdleOptions{FailOnError: true}); err == nil || !strings.Contains(err.Error(), "1 failed task") {
			t.Fatal(err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if calls != len(counts) {
		t.Errorf("unexpected status requests: %d", calls)
	}
}

func TestAwaitIdleSessionResetAndLateResponse(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	rows := make(chan [3]int, 8)
	for _, row := range [][3]int{{1, 2, 3}, {2, 2, 0}, {2, 3, 0}, {2, 2, 1}, {2, 3, 2}, {1, 9, 9}, {2, 3, 2}, {3, 1, 0}} {
		rows <- row
	}
	close(rows)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, ":awaitIdle") {
			w.Write([]byte("{}"))
			return
		}
		row := <-rows
		if row[2] == 1 {
			close(started)
			<-release
		}
		json.NewEncoder(w).Encode(map[string]any{"status": map[string]any{"epoch": row[0], "deadLettered": row[1], "tasks": map[string]int{"failedTotal": row[2]}}})
	}))
	defer srv.Close()
	world := fireemu.Start(t, fireemu.Options{BinaryPath: buildMockDaemon(t, srv.URL, filepath.Join(t.TempDir(), "args")), NoConfigDiscovery: true})
	world.Endpoints["functions"] = fireemu.Endpoint{}
	check := func() error {
		_, err := world.AwaitIdleWithOptions("", 0, fireemu.AwaitIdleOptions{FailOnError: true})
		return err
	}
	if _, err := world.AwaitIdle("", 0); err != nil {
		t.Fatal(err)
	}
	if err := check(); err != nil {
		t.Fatal(err)
	}
	if err := check(); err == nil || !strings.Contains(err.Error(), "1 dead-lettered event(s), 0 failed task") {
		t.Fatalf("new event: %v", err)
	}
	late := make(chan error, 1)
	go func() { late <- check() }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("late request did not start")
	}
	err := check()
	close(release)
	if err == nil || !strings.Contains(err.Error(), "0 dead-lettered event(s), 2 failed task") {
		t.Fatalf("new tasks: %v", err)
	}
	if err := <-late; err != nil {
		t.Fatal(err)
	}
	if err := check(); err != nil {
		t.Fatal(err)
	}
	if err := check(); err != nil {
		t.Fatal(err)
	}
	if err := check(); err == nil || !strings.Contains(err.Error(), "1 dead-lettered") {
		t.Fatalf("restored event: %v", err)
	}
}

func TestDatabaseEmulatorHost(t *testing.T) {
	const key = "FIREBASE_DATABASE_EMULATOR_HOST"
	w := &fireemu.World{ProjectID: "demo-db", Environment: map[string]string{key: "127.0.0.1:9000"}}
	host := w.DatabaseEmulatorHost()
	u, err := url.ParseRequestURI(host)
	if err != nil || host != "localhost:9000?ns=demo-db-default-rtdb" || u.Query().Get("ns") != w.ProjectID+"-default-rtdb" {
		t.Fatalf("invalid Admin SDK host %q: %v", host, err)
	}
	w.SetEnv(t)
	if os.Getenv(key) != "127.0.0.1:9000" {
		t.Fatal("SetEnv changed the shared host format")
	}
	if (&fireemu.World{}).DatabaseEmulatorHost() != "" {
		t.Fatal("unexpected database host for an unselected service")
	}
}
