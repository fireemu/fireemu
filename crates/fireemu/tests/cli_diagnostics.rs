//! Integration tests for CLI configuration, plan, and service-selection diagnostics.

use std::path::PathBuf;
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_fireemu")
}

fn scratch(label: &str) -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "fireemu-cli-diag-{label}-{}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn config_show_explicit_includes_rtdb_rules_with_origin_and_path() {
    let dir = scratch("rtdb-rules");
    std::fs::write(
        dir.join("database.rules.json"),
        r#"{"rules":{".read":false,".write":false}}"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("firebase.json"),
        r#"{"database":{"rules":"database.rules.json"}}"#,
    )
    .unwrap();

    let text_out = Command::new(bin())
        .current_dir(&dir)
        .args(["config", "show", "--explicit"])
        .output()
        .unwrap();
    assert!(
        text_out.status.success(),
        "config show failed: {}",
        String::from_utf8_lossy(&text_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&text_out.stdout);
    assert!(
        stdout.contains("database.rules") && stdout.contains("database.rules.json"),
        "expected RTDB rules path in text output, got:\n{stdout}"
    );
    assert!(
        stdout.contains("firebase.json"),
        "expected firebase.json origin in text output, got:\n{stdout}"
    );

    let json_out = Command::new(bin())
        .current_dir(&dir)
        .args(["config", "show", "--explicit", "--json"])
        .output()
        .unwrap();
    assert!(json_out.status.success());
    let rows: Vec<serde_json::Value> = serde_json::from_slice(&json_out.stdout).unwrap();
    let row = rows
        .iter()
        .find(|r| r["key"] == "database.rules")
        .expect("database.rules row must be present in --explicit --json");
    assert_eq!(row["source"], "explicit");
    assert_eq!(row["originKey"], "database.rules");
    assert!(
        row["value"]
            .as_str()
            .is_some_and(|v| v.ends_with("database.rules.json")),
        "unexpected value: {row}"
    );
    assert!(
        row["file"]
            .as_str()
            .is_some_and(|f| f.ends_with("firebase.json")),
        "unexpected file: {row}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn plan_with_deny_inherited_env_refuses_without_contradictory_kept_warning() {
    let dir = scratch("deny-env");
    let out = Command::new(bin())
        .current_dir(&dir)
        .env("FIRESTORE_EMULATOR_HOST", "127.0.0.1:19999")
        .args([
            "up",
            "--no-config-discovery",
            "--plan",
            "--only",
            "auth",
            "--deny-inherited-emulator-env",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.contains("FIRESTORE_EMULATOR_HOST"),
        "expected refused variable name in output:\n{combined}"
    );
    assert!(
        combined.contains("--allow-inherited-emulator-env"),
        "expected remediation flag in output:\n{combined}"
    );
    assert!(
        !combined.contains("the command keeps the value"),
        "must not emit contradictory kept-value warning when denying:\n{combined}"
    );
    assert!(
        !combined.contains("Pass --deny-inherited-emulator-env"),
        "must not recommend --deny-inherited-emulator-env when already set:\n{combined}"
    );
    assert!(
        combined.contains("inherited, denied: this run does not start the service"),
        "expected denied disposition in plan text:\n{combined}"
    );
    assert!(
        !combined.contains("inherited, kept: this run does not start the service"),
        "must not label denied variable as kept in plan text:\n{combined}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn only_remoteconfig_points_to_control_listener() {
    let out = Command::new(bin())
        .args(["up", "--no-config-discovery", "--only", "remoteconfig"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("control listener"),
        "expected control listener guidance, got:\n{stderr}"
    );
    assert!(
        stderr.contains("/v1/projects/<project>/remoteConfig"),
        "expected Remote Config route hint, got:\n{stderr}"
    );
}
