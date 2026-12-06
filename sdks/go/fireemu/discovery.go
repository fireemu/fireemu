package fireemu

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// awaitIdleRequestMargin is how much longer than the requested wait an awaitIdle request may
// take: the daemon holds the answer for up to timeoutSeconds and then still has to send it.
const awaitIdleRequestMargin = 5 * time.Second

// awaitIdleRequestTimeout is the HTTP timeout of one awaitIdle request: the world's request
// timeout, or the requested wait plus awaitIdleRequestMargin when that is longer.
func awaitIdleRequestTimeout(requestTimeout time.Duration, timeoutSeconds int) time.Duration {
	wait := time.Duration(timeoutSeconds)*time.Second + awaitIdleRequestMargin
	if wait > requestTimeout {
		return wait
	}
	return requestTimeout
}

// effectiveUID is os.Geteuid, replaceable in tests.
var effectiveUID = os.Geteuid

// trustsOwner is Trust::trusts of crates/fireemu/src/config_discovery.rs: the effective user,
// root, and, when the effective user is root, the user SUDO_UID names (parsed as Rust parses a
// u32: decimal digits with an optional leading plus sign). sudoUID is empty when SUDO_UID is unset.
func trustsOwner(owner, euid uint32, sudoUID string) bool {
	if owner == euid || owner == 0 {
		return true
	}
	if euid != 0 {
		return false
	}
	// ParseUint takes no sign, so only the one plus sign Rust allows is removed first.
	value, err := strconv.ParseUint(strings.TrimPrefix(sudoUID, "+"), 10, 32)
	return err == nil && uint32(value) == owner
}

// openRegularFile is config_discovery::open: the candidate's metadata read from a handle opened
// for reading (following a symbolic link, never blocking on a FIFO), or false when it cannot be
// opened or is not a regular file.
func openRegularFile(path string) (os.FileInfo, bool) {
	f, err := os.OpenFile(path, candidateOpenFlags, 0)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, false
	}
	return info, true
}

// valueOptions are the `fireemu up` options that take a value (parse_raw_options in
// crates/fireemu/src/main.rs). Their value is never read as an option, so
// `--functions --no-config-discovery` names a directory and leaves discovery on. Options with an
// optional value take none that starts with "-", so they need no entry.
var valueOptions = map[string]bool{
	"--allow-inherited-emulator-env": true,
	"--auth-port":                    true,
	"--clock-start":                  true,
	"--config":                       true,
	"--database-port":                true,
	"--eventarc-port":                true,
	"--firebase-json":                true,
	"--firestore-port":               true,
	"--functions":                    true,
	"--functions-port":               true,
	"--hosting-port":                 true,
	"--http-port":                    true,
	"--hub-port":                     true,
	"--import":                       true,
	"--log-verbosity":                true,
	"--logging-port":                 true,
	"--only":                         true,
	"--project":                      true,
	"-P":                             true,
	"--pubsub-port":                  true,
	"--ready-file":                   true,
	"--seed":                         true,
	"--seed-ready-file":              true,
	"--storage-port":                 true,
	"--tasks-port":                   true,
	"--ui-port":                      true,
}

// configOptions reads extraArgs as the daemon does and reports whether they name a
// configuration file (--config) and whether they turn the search for fireemu.toml /
// fireemu.json off (--firebase-json, --no-config-discovery).
func configOptions(extraArgs []string) (named, off bool) {
	for i := 0; i < len(extraArgs); i++ {
		arg := extraArgs[i]
		switch {
		case arg == "--config" || arg == "-c" || strings.HasPrefix(arg, "--config="):
			named = true
		case arg == "--firebase-json" || arg == "--no-config-discovery":
			off = true
		}
		if valueOptions[arg] {
			i++
		}
	}
	return named, off
}

// discoversProjectConfig reports whether `fireemu up`, started with these options, loads a
// fireemu configuration file: one named with --config, or the fireemu.toml / fireemu.json the
// daemon discovers in its working directory. It mirrors discover_project_config
// (crates/fireemu/src/main.rs) and config_discovery::discover; a firebase.json cannot set the
// clock, so it is not looked for.
func discoversProjectConfig(opts Options) bool {
	named, off := configOptions(opts.ExtraArgs)
	if opts.ConfigPath != "" || named {
		return true
	}
	if opts.FirebaseJSON != "" || opts.NoConfigDiscovery || off {
		return false
	}
	dir := opts.WorkDir
	if dir == "" {
		wd, err := os.Getwd()
		if err != nil {
			return false // without a working directory the daemon searches nothing
		}
		dir = wd
	}
	dirInfo, err := os.Stat(dir)
	if err != nil {
		return false
	}
	if judgesOwnership && dirInfo.Mode().Perm()&0o002 != 0 {
		return false // a working directory any user can write is not searched
	}
	// Not filepath.Join: it would clean "link/.." lexically, while the daemon's directory is
	// the one the operating system resolves.
	sep := string(os.PathSeparator)
	toml, hasToml := openRegularFile(dir + sep + "fireemu.toml")
	jsonFile, hasJSON := openRegularFile(dir + sep + "fireemu.json")
	if hasToml && hasJSON {
		return true // both: the daemon refuses to start, so no default is worth adding
	}
	found := toml
	if !hasToml {
		if !hasJSON {
			return false
		}
		found = jsonFile
	}
	if !judgesOwnership {
		return true
	}
	if owner, ok := fileOwner(found); ok && !trustsOwner(owner, uint32(effectiveUID()), os.Getenv("SUDO_UID")) {
		return false // skipped by the daemon with a warning; its built-in defaults apply
	}
	return found.Mode().Perm()&0o002 == 0
}

// clockStartArgs is the --clock-start argument: an explicit ClockStart always, the SDK default
// only when the daemon loads no configuration file, so the file's daemon.clockStart or
// daemon.clock decides.
func clockStartArgs(opts Options) []string {
	if opts.RealtimeClock {
		return nil
	}
	if opts.ClockStart != "" {
		return []string{"--clock-start", opts.ClockStart}
	}
	if discoversProjectConfig(opts) {
		return nil
	}
	return []string{"--clock-start", defaultClockStart}
}
