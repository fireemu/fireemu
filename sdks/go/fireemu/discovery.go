package fireemu

import (
	"os"
	"path/filepath"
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
// u32: decimal digits with an optional leading plus sign).
func trustsOwner(owner, euid uint32, sudoUID string, hasSudoUID bool) bool {
	if owner == euid || owner == 0 {
		return true
	}
	if euid != 0 || !hasSudoUID {
		return false
	}
	digits := strings.TrimPrefix(sudoUID, "+")
	if digits == "" || strings.TrimLeft(digits, "0123456789") != "" {
		return false
	}
	value, err := strconv.ParseUint(digits, 10, 32)
	return err == nil && uint32(value) == owner
}

// regularFile stats path, following a symbolic link as the daemon judges its target, and
// answers only for a regular file.
func regularFile(path string) (os.FileInfo, bool) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, false
	}
	return info, true
}

func hasArg(args []string, name string) bool {
	for _, arg := range args {
		if arg == name {
			return true
		}
	}
	return false
}

// discoversProjectConfig reports whether `fireemu up`, started with these options, loads a
// fireemu configuration file: one named with --config, or the fireemu.toml / fireemu.json the
// daemon discovers in its working directory. It mirrors discover_project_config
// (crates/fireemu/src/main.rs) and config_discovery::discover; a firebase.json cannot set the
// clock, so it is not looked for.
func discoversProjectConfig(opts Options) bool {
	if opts.ConfigPath != "" || hasConfigFlag(opts.ExtraArgs) {
		return true
	}
	if opts.FirebaseJSON != "" || opts.NoConfigDiscovery ||
		hasArg(opts.ExtraArgs, "--firebase-json") || hasArg(opts.ExtraArgs, "--no-config-discovery") {
		return false
	}
	dir := opts.WorkDir
	if dir == "" {
		wd, err := os.Getwd()
		if err != nil {
			return false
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
	toml, hasToml := regularFile(filepath.Join(dir, "fireemu.toml"))
	jsonFile, hasJSON := regularFile(filepath.Join(dir, "fireemu.json"))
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
	if owner, ok := fileOwner(found); ok {
		euid := effectiveUID()
		sudoUID, hasSudoUID := os.LookupEnv("SUDO_UID")
		if euid >= 0 && !trustsOwner(owner, uint32(euid), sudoUID, hasSudoUID) {
			return false // skipped by the daemon with a warning; its built-in defaults apply
		}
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
