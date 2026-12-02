//! Integration tests for explicit seed-completion readiness (`--seed-ready-file`).

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_fireemu")
}

fn scratch(label: &str) -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "fireemu-seed-ready-{label}-{}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[cfg(unix)]
fn wait_for_file(path: &Path, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if path.exists() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    path.exists()
}

#[test]
fn seed_ready_file_requires_seed_and_distinct_path() {
    let dir = scratch("usage");
    let ready = dir.join("ready.json");

    let missing_seed = Command::new(bin())
        .args(["up", "--seed-ready-file"])
        .arg(&ready)
        .output()
        .unwrap();
    assert_eq!(missing_seed.status.code(), Some(2));
    let err = String::from_utf8_lossy(&missing_seed.stderr);
    assert!(
        err.contains("--seed-ready-file requires --seed"),
        "unexpected stderr: {err}"
    );

    let same_path = Command::new(bin())
        .args(["up", "--seed", "true", "--ready-file"])
        .arg(&ready)
        .arg("--seed-ready-file")
        .arg(&ready)
        .output()
        .unwrap();
    assert_eq!(same_path.status.code(), Some(2));
    let err = String::from_utf8_lossy(&same_path.stderr);
    assert!(err.contains("different path"), "unexpected stderr: {err}");

    let marker = dir.join("must-not-run");
    let rel_vs_abs = Command::new(bin())
        .current_dir(&dir)
        .args([
            "up",
            "--seed",
            &format!("touch '{}'", marker.display()),
            "--ready-file",
            "ready.json",
            "--seed-ready-file",
        ])
        .arg(&ready)
        .output()
        .unwrap();
    assert_eq!(rel_vs_abs.status.code(), Some(2));
    assert!(!marker.exists(), "seed must not run when paths alias");

    #[cfg(unix)]
    {
        let alias_dir = dir.join("alias");
        std::os::unix::fs::symlink(&dir, &alias_dir).unwrap();
        let via_symlink = Command::new(bin())
            .args([
                "up",
                "--seed",
                &format!("touch '{}'", marker.display()),
                "--ready-file",
            ])
            .arg(&ready)
            .arg("--seed-ready-file")
            .arg(alias_dir.join("ready.json"))
            .output()
            .unwrap();
        assert_eq!(via_symlink.status.code(), Some(2));
        assert!(
            !marker.exists(),
            "seed must not run when symlink aliases ready-file"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn seed_ready_file_waits_for_delayed_seed_while_ready_file_is_available_for_discovery() {
    let dir = scratch("delayed-success");
    let ready = dir.join("ready.json");
    let seed_ready = dir.join("seed-ready.json");
    let marker = dir.join("seeded.txt");
    let seed_cmd = format!(
        "test -n \"$FIREBASE_AUTH_EMULATOR_HOST\" && sleep 0.4 && printf ok > '{}'",
        marker.display()
    );

    let mut child = Command::new(bin())
        .args([
            "up",
            "--no-config-discovery",
            "--only",
            "auth",
            "--http-port",
            "0",
            "--ui-port",
            "0",
            "--hub-port",
            "0",
            "--logging-port",
            "0",
            "--owner-stdin",
            "--ready-file",
        ])
        .arg(&ready)
        .arg("--seed-ready-file")
        .arg(&seed_ready)
        .arg("--seed")
        .arg(&seed_cmd)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    assert!(
        wait_for_file(&ready, Duration::from_secs(15)),
        "listener ready file was not published"
    );
    assert!(
        !seed_ready.exists(),
        "seed-ready file must not appear before delayed seed completes"
    );
    assert!(
        wait_for_file(&seed_ready, Duration::from_secs(15)),
        "seed-ready file was not published after seed completed"
    );
    assert!(
        marker.exists(),
        "seed output must already be visible once seed-ready file is published"
    );

    let descriptor: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&seed_ready).unwrap()).unwrap();
    assert_eq!(descriptor["seed"]["status"], "completed");
    assert!(descriptor["controlUrl"].as_str().is_some());
    assert!(descriptor["controlToken"].as_str().is_some());
    assert!(descriptor["environment"]["FIREBASE_AUTH_EMULATOR_HOST"]
        .as_str()
        .is_some());

    // Closing owner stdin shuts the daemon down and withdraws both descriptors.
    drop(child.stdin.take());
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "daemon failed on shutdown: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!ready.exists(), "ready file should be withdrawn on exit");
    assert!(
        !seed_ready.exists(),
        "seed-ready file should be withdrawn on exit"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn seed_ready_file_is_not_published_when_seed_exits_nonzero() {
    let dir = scratch("nonzero");
    let ready = dir.join("ready.json");
    let seed_ready = dir.join("seed-ready.json");

    let out = Command::new(bin())
        .args([
            "up",
            "--no-config-discovery",
            "--only",
            "auth",
            "--http-port",
            "0",
            "--ui-port",
            "0",
            "--hub-port",
            "0",
            "--logging-port",
            "0",
            "--ready-file",
        ])
        .arg(&ready)
        .arg("--seed-ready-file")
        .arg(&seed_ready)
        .args(["--seed", "sleep 0.2; exit 7"])
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("seed command exited with status 7"),
        "unexpected stderr: {err}"
    );
    assert!(
        !seed_ready.exists(),
        "seed-ready file must never be published when seed exits non-zero"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn seed_ready_file_is_not_published_when_shutdown_interrupts_seed() {
    let dir = scratch("interrupted");
    let ready = dir.join("ready.json");
    let seed_ready = dir.join("seed-ready.json");

    let mut child = Command::new(bin())
        .args([
            "up",
            "--no-config-discovery",
            "--only",
            "auth",
            "--http-port",
            "0",
            "--ui-port",
            "0",
            "--hub-port",
            "0",
            "--logging-port",
            "0",
            "--owner-stdin",
            "--ready-file",
        ])
        .arg(&ready)
        .arg("--seed-ready-file")
        .arg(&seed_ready)
        .args(["--seed", "sleep 30"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    assert!(
        wait_for_file(&ready, Duration::from_secs(15)),
        "listener ready file was not published"
    );
    // Shut down while the seed is still running.
    drop(child.stdin.take());
    let start = Instant::now();
    let out = child.wait_with_output().unwrap();
    assert!(
        start.elapsed() < Duration::from_secs(15),
        "daemon took too long to stop interrupted seed"
    );
    assert!(
        !seed_ready.exists(),
        "seed-ready file must not be published when seed is interrupted"
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("seed interrupted"),
        "expected interruption message, got: {err}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
