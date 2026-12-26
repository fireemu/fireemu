package fireemu

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// discoveryTable is the PICT table of the clock-start decision: 24 rows over 7 factors (config
// flag, firebase.json flag, discovery switch, working directory mode, fireemu.toml,
// fireemu.json, clock option), with 11 required rows seeded.
var discoveryTable = [][7]string{
	{"none", "none", "no", "private", "absent", "absent", "unset"},
	{"none", "none", "no", "private", "regular", "absent", "unset"},
	{"none", "none", "no", "private", "absent", "regular", "unset"},
	{"none", "none", "no", "worldWritable", "regular", "absent", "unset"},
	{"none", "none", "no", "private", "worldWritable", "absent", "unset"},
	{"none", "none", "no", "private", "directory", "regular", "unset"},
	{"none", "option", "no", "private", "regular", "absent", "unset"},
	{"none", "none", "extraFlag", "private", "regular", "absent", "unset"},
	{"none", "none", "no", "private", "regular", "absent", "explicit"},
	{"none", "none", "no", "private", "regular", "absent", "disabled"},
	{"none", "none", "no", "private", "worldWritable", "regular", "unset"},
	{"configOption", "extraFlag", "option", "worldWritable", "regular", "worldWritable", "explicit"},
	{"extraConfigFlag", "option", "extraFlag", "worldWritable", "worldWritable", "worldWritable", "disabled"},
	{"extraConfigFlag", "option", "option", "worldWritable", "directory", "regular", "explicit"},
	{"none", "extraFlag", "option", "private", "absent", "regular", "disabled"},
	{"extraConfigFlag", "extraFlag", "no", "private", "regular", "worldWritable", "unset"},
	{"extraConfigFlag", "extraFlag", "extraFlag", "worldWritable", "absent", "absent", "explicit"},
	{"configOption", "none", "option", "private", "absent", "worldWritable", "unset"},
	{"configOption", "extraFlag", "extraFlag", "worldWritable", "directory", "regular", "disabled"},
	{"configOption", "option", "no", "private", "regular", "regular", "disabled"},
	{"configOption", "extraFlag", "option", "private", "worldWritable", "absent", "explicit"},
	{"none", "none", "option", "private", "directory", "worldWritable", "disabled"},
	{"extraConfigFlag", "none", "extraFlag", "worldWritable", "directory", "absent", "disabled"},
	{"extraConfigFlag", "option", "no", "private", "absent", "absent", "explicit"},
}

// expectedDiscovery restates the rule of crates/fireemu/src/config_discovery.rs independently.
func expectedDiscovery(config, firebaseJSON, noDiscovery, workdir, toml, jsonFile string) bool {
	if config != "none" {
		return true
	}
	if firebaseJSON != "none" || noDiscovery != "no" || workdir == "worldWritable" {
		return false
	}
	tomlFile := toml == "regular" || toml == "worldWritable"
	jsonRegular := jsonFile == "regular" || jsonFile == "worldWritable"
	switch {
	case tomlFile && jsonRegular:
		return true
	case tomlFile:
		return toml == "regular"
	case jsonRegular:
		return jsonFile == "regular"
	}
	return false
}

func arrangeProject(t *testing.T, workdir, toml, jsonFile string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "project")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []struct{ name, kind string }{{"fireemu.toml", toml}, {"fireemu.json", jsonFile}} {
		path := filepath.Join(dir, f.name)
		switch f.kind {
		case "absent":
			continue
		case "directory":
			if err := os.Mkdir(path, 0o755); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.WriteFile(path, []byte("{}"), 0o644); err != nil {
			t.Fatal(err)
		}
		mode := os.FileMode(0o644)
		if f.kind == "worldWritable" {
			mode = 0o666
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	mode := os.FileMode(0o755)
	switch workdir {
	case "worldWritable":
		mode = 0o777
	case "groupWritable":
		mode = 0o775
	}
	if err := os.Chmod(dir, mode); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
	return dir
}

func TestClockStartDefaultFollowsConfigDiscovery(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("modes are only judged on Unix")
	}
	for _, row := range discoveryTable {
		config, firebaseJSON, noDiscovery, workdir, toml, jsonFile, clock := row[0], row[1], row[2], row[3], row[4], row[5], row[6]
		dir := arrangeProject(t, workdir, toml, jsonFile)
		opts := Options{WorkDir: dir}
		switch config {
		case "configOption":
			opts.ConfigPath = "cfg.toml"
		case "extraConfigFlag":
			opts.ExtraArgs = append(opts.ExtraArgs, "--config", "other.toml")
		}
		switch firebaseJSON {
		case "option":
			opts.FirebaseJSON = "firebase.json"
		case "extraFlag":
			opts.ExtraArgs = append(opts.ExtraArgs, "--firebase-json", "firebase.json")
		}
		switch noDiscovery {
		case "option":
			opts.NoConfigDiscovery = true
		case "extraFlag":
			opts.ExtraArgs = append(opts.ExtraArgs, "--no-config-discovery")
		}
		switch clock {
		case "explicit":
			opts.ClockStart = "2030-06-01T00:00:00Z"
		case "disabled":
			opts.RealtimeClock = true
		}
		var want []string
		switch {
		case clock == "explicit":
			want = []string{"--clock-start", "2030-06-01T00:00:00Z"}
		case clock == "disabled":
		case expectedDiscovery(config, firebaseJSON, noDiscovery, workdir, toml, jsonFile):
		default:
			want = []string{"--clock-start", defaultClockStart}
		}
		got := clockStartArgs(opts)
		if len(got) != len(want) || (len(got) == 2 && (got[0] != want[0] || got[1] != want[1])) {
			t.Errorf("row %v: got %q, want %q", row, got, want)
		}
	}
}

func TestTrustedOwnersMirrorTheDaemon(t *testing.T) {
	cases := []struct {
		owner, euid uint32
		sudo        string
		want        bool
	}{
		{501, 501, "", true},
		{0, 501, "", true},
		{502, 501, "", false},
		// SUDO_UID counts only when the effective user is root.
		{502, 501, "502", false},
		{502, 0, "502", true},
		{502, 0, "+502", true},
		{502, 0, "0502", true},
		{502, 0, "503", false},
		{502, 0, "501", false},
		{502, 0, "", false},
		{502, 0, "abc", false},
		{502, 0, "-502", false},
		{502, 0, " 502", false},
		{502, 0, "502 ", false},
		{502, 0, "0x1f6", false},
		{502, 0, "5_02", false},
		{502, 0, "++502", false},
		// Out of the u32 range, including values whose low 32 bits name the owner.
		{502, 0, "4294967798", false},
		{4294967295, 0, "4294967296", false},
		{4294967295, 0, "4294967295", true},
		// Rust reads any number of leading zeros.
		{502, 0, strings.Repeat("0", 4301) + "502", true},
		{502, 0, "+" + strings.Repeat("0", 4301) + "502", true},
	}
	for _, c := range cases {
		if got := trustsOwner(c.owner, c.euid, c.sudo); got != c.want {
			t.Errorf("trustsOwner(%d, euid %d, SUDO_UID %q) = %v, want %v", c.owner, c.euid, c.sudo, got, c.want)
		}
	}
}

// TestDiscoveryNearMisses checks each input of the decision alone against a discovered
// fireemu.toml (or its absence), next to the PICT table's pairwise rows.
func TestDiscoveryNearMisses(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("modes are only judged on Unix")
	}
	cases := []struct {
		name         string
		workdir      string
		toml, json   string
		tomlFileMode os.FileMode
		opts         Options
		want         bool
	}{
		{name: "toml alone", workdir: "private", toml: "regular", json: "absent", want: true},
		{name: "json alone", workdir: "private", toml: "absent", json: "regular", want: true},
		{name: "world-writable json alone", workdir: "private", toml: "absent", json: "worldWritable", want: false},
		{name: "directory named fireemu.toml alone", workdir: "private", toml: "directory", json: "absent", want: false},
		{name: "toml others may execute", workdir: "private", toml: "regular", json: "absent", tomlFileMode: 0o645, want: true},
		{name: "group-writable toml", workdir: "private", toml: "regular", json: "absent", tomlFileMode: 0o664, want: true},
		{name: "group-writable working directory", workdir: "groupWritable", toml: "regular", json: "absent", want: true},
		{name: "toml with FirebaseJSON", workdir: "private", toml: "regular", json: "absent", opts: Options{FirebaseJSON: "firebase.json"}, want: false},
		{name: "toml with NoConfigDiscovery", workdir: "private", toml: "regular", json: "absent", opts: Options{NoConfigDiscovery: true}, want: false},
		{name: "toml with extra --firebase-json", workdir: "private", toml: "regular", json: "absent", opts: Options{ExtraArgs: []string{"--firebase-json", "f.json"}}, want: false},
		{name: "toml with extra --no-config-discovery", workdir: "private", toml: "regular", json: "absent", opts: Options{ExtraArgs: []string{"--no-config-discovery"}}, want: false},
		{name: "toml with an unrelated extra flag", workdir: "private", toml: "regular", json: "absent", opts: Options{ExtraArgs: []string{"--log-verbosity", "debug"}}, want: true},
		{name: "nothing with an unrelated extra flag", workdir: "private", toml: "absent", json: "absent", opts: Options{ExtraArgs: []string{"--log-verbosity", "debug"}}, want: false},
		{name: "ConfigPath without files", workdir: "worldWritable", toml: "absent", json: "absent", opts: Options{ConfigPath: "c.toml"}, want: true},
	}
	for _, c := range cases {
		dir := arrangeProject(t, c.workdir, c.toml, c.json)
		if c.tomlFileMode != 0 {
			if err := os.Chmod(filepath.Join(dir, "fireemu.toml"), c.tomlFileMode); err != nil {
				t.Fatal(err)
			}
		}
		opts := c.opts
		opts.WorkDir = dir
		if got := discoversProjectConfig(opts); got != c.want {
			t.Errorf("%s: discoversProjectConfig = %v, want %v", c.name, got, c.want)
		}
	}
	if discoversProjectConfig(Options{WorkDir: filepath.Join(t.TempDir(), "missing")}) {
		t.Error("a working directory that does not exist holds no configuration")
	}
}

func TestSudoUIDNamesATrustedOwnerUnderRoot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("ownership is only judged on Unix")
	}
	me := os.Geteuid()
	if me == 0 {
		t.Skip("needs a non-root owner")
	}
	dir := arrangeProject(t, "private", "regular", "absent")
	original := effectiveUID
	effectiveUID = func() int { return 0 }
	defer func() { effectiveUID = original }()
	t.Setenv("SUDO_UID", strconv.Itoa(me))
	if !discoversProjectConfig(Options{WorkDir: dir}) {
		t.Fatal("under root, a file the SUDO_UID user owns is trusted")
	}
	t.Setenv("SUDO_UID", strconv.Itoa(me+1))
	if discoversProjectConfig(Options{WorkDir: dir}) {
		t.Fatal("under root, a file another user owns is skipped")
	}
}

func TestUntrustedOwnerIsNotLoaded(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("ownership is only judged on Unix")
	}
	dir := arrangeProject(t, "private", "regular", "absent")
	if !discoversProjectConfig(Options{WorkDir: dir}) {
		t.Fatal("a fireemu.toml the user owns must be discovered")
	}
	if os.Geteuid() == 0 {
		t.Skip("files root owns are always trusted")
	}
	original := effectiveUID
	effectiveUID = func() int { return os.Geteuid() + 1 }
	defer func() { effectiveUID = original }()
	if discoversProjectConfig(Options{WorkDir: dir}) {
		t.Fatal("a fireemu.toml another user owns is skipped by the daemon")
	}
}

func TestDiscoveryUsesTheProcessDirectoryWithoutWorkDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("modes are only judged on Unix")
	}
	dir := arrangeProject(t, "private", "regular", "absent")
	previous, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(previous) }()
	if !discoversProjectConfig(Options{}) {
		t.Fatal("without WorkDir the daemon searches the test process directory")
	}
}

func TestAwaitIdleRequestTimeoutCoversTheWait(t *testing.T) {
	cases := []struct {
		request time.Duration
		seconds int
		want    time.Duration
	}{
		{80 * time.Second, 0, 80 * time.Second},
		{80*time.Second - 1, 75, 80 * time.Second},
		{80 * time.Second, 75, 80 * time.Second},
		{80 * time.Second, 76, 81 * time.Second},
		{80 * time.Second, 120, 125 * time.Second},
		{80 * time.Second, 600, 605 * time.Second},
		{time.Second, 3, 8 * time.Second},
		{700 * time.Second, 600, 700 * time.Second},
	}
	for _, c := range cases {
		if got := awaitIdleRequestTimeout(c.request, c.seconds); got != c.want {
			t.Errorf("awaitIdleRequestTimeout(%v, %d) = %v, want %v", c.request, c.seconds, got, c.want)
		}
	}
}

func TestDiscoveryWithoutAWorkingDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a removed working directory is a Unix case")
	}
	previous, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "gone")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(previous) }()
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Getwd(); err == nil {
		t.Skip("this platform still names a removed working directory")
	}
	// The daemon finds nothing without a working directory (ConfigOrigin::NoWorkingDirectory).
	if discoversProjectConfig(Options{}) {
		t.Fatal("no working directory means no discovered configuration")
	}
}

func TestDiscoveryFollowsTheDaemonsOpen(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs Unix modes and a user that file modes restrict")
	}
	// An unreadable candidate cannot be opened, so the daemon looks at the next one.
	dir := arrangeProject(t, "private", "regular", "absent")
	toml := filepath.Join(dir, "fireemu.toml")
	if err := os.Chmod(toml, 0o000); err != nil {
		t.Fatal(err)
	}
	if discoversProjectConfig(Options{WorkDir: dir}) {
		t.Error("an unreadable fireemu.toml alone is not loaded")
	}
	if err := os.WriteFile(filepath.Join(dir, "fireemu.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !discoversProjectConfig(Options{WorkDir: dir}) {
		t.Error("an unreadable fireemu.toml beside a readable fireemu.json loads the JSON")
	}
	_ = os.Chmod(toml, 0o644)
}

func TestDiscoveryResolvesWorkDirLikeTheOperatingSystem(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symbolic links need privileges on Windows")
	}
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.MkdirAll(filepath.Join(real, "child"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(real, "child"), filepath.Join(base, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(real, "fireemu.toml"), []byte("schemaVersion = 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// "link/.." is real/child/.., that is real, where the daemon starts.
	if !discoversProjectConfig(Options{WorkDir: base + "/link/.."}) {
		t.Error("the fireemu.toml of the directory the OS resolves is discovered")
	}
}

func TestConfigOptionsSkipOptionValues(t *testing.T) {
	cases := []struct {
		args       []string
		named, off bool
	}{
		{nil, false, false},
		{[]string{"--config", "c.toml"}, true, false},
		{[]string{"--config=c.toml"}, true, false},
		{[]string{"-c", "c.toml"}, true, false},
		{[]string{"--firebase-json", "f.json"}, false, true},
		{[]string{"--no-config-discovery"}, false, true},
		{[]string{"--functions", "--no-config-discovery"}, false, false},
		{[]string{"--only", "--config"}, false, false},
		{[]string{"--firebase-json", "--config"}, false, true},
		{[]string{"-P", "--firebase-json"}, false, false},
		{[]string{"--log-verbosity", "debug", "--no-config-discovery"}, false, true},
		{[]string{"--inspect-functions", "--no-config-discovery"}, false, true},
		{[]string{"--only"}, false, false},
		{[]string{"--auth-port", "9099"}, false, false},
		{[]string{"script.sh"}, false, false},
		{[]string{"a--config=b"}, false, false},
	}
	for _, c := range cases {
		named, off := configOptions(c.args)
		if named != c.named || off != c.off {
			t.Errorf("configOptions(%q) = (%v, %v), want (%v, %v)", c.args, named, off, c.named, c.off)
		}
	}
	// The options of parse_raw_options (crates/fireemu/src/main.rs) that take a required value.
	daemonValueOptions := []string{
		"--allow-inherited-emulator-env",
		"--auth-port",
		"--clock-start",
		"--config",
		"--database-port",
		"--eventarc-port",
		"--firebase-json",
		"--firestore-port",
		"--functions",
		"--functions-port",
		"--hosting-port",
		"--http-port",
		"--hub-port",
		"--import",
		"--log-verbosity",
		"--logging-port",
		"--only",
		"--project",
		"-P",
		"--pubsub-port",
		"--ready-file",
		"--seed",
		"--seed-ready-file",
		"--storage-port",
		"--tasks-port",
		"--ui-port",
	}
	if len(valueOptions) != len(daemonValueOptions) {
		t.Errorf("valueOptions has %d entries, the daemon %d", len(valueOptions), len(daemonValueOptions))
	}
	for _, flag := range daemonValueOptions {
		if !valueOptions[flag] {
			t.Errorf("valueOptions misses %s", flag)
		}
		if flag == "--firebase-json" {
			continue // turns discovery off itself
		}
		if _, off := configOptions([]string{flag, "--no-config-discovery"}); off {
			t.Errorf("the value of %s is read as an option", flag)
		}
	}
}

func TestAFIFOCandidateNeitherBlocksNorCounts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs named pipes")
	}
	dir := arrangeProject(t, "private", "absent", "absent")
	if err := mkfifo(filepath.Join(dir, "fireemu.toml")); err != nil {
		t.Skip("mkfifo:", err)
	}
	firebase := filepath.Join(dir, "firebase.json")
	if err := mkfifo(firebase); err != nil {
		t.Fatal(err)
	}
	done := make(chan bool, 1)
	go func() {
		var data []byte
		_, ok := openRegularFile(firebase, &data)
		done <- ok || discoversProjectConfig(Options{WorkDir: dir})
	}()
	select {
	case got := <-done:
		if got {
			t.Fatal("a FIFO candidate is not a configuration file")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("opening a FIFO candidate blocked")
	}
}

func TestTimeoutOrDefaultKeepsEveryPositiveTimeout(t *testing.T) {
	fallback := 30 * time.Second
	cases := []struct {
		configured, want time.Duration
	}{
		{0, fallback},
		{-1, fallback},
		{-time.Hour, fallback},
		{1, 1},
		{time.Second, time.Second},
		{time.Hour, time.Hour},
	}
	for _, c := range cases {
		if got := timeoutOrDefault(c.configured, fallback); got != c.want {
			t.Errorf("timeoutOrDefault(%v, %v) = %v, want %v", c.configured, fallback, got, c.want)
		}
	}
}
