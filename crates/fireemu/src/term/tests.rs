use proptest::prelude::*;

use super::{paint_always, paint_line};

fn strip_ansi(text: &str) -> String {
    let mut out = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            for next in chars.by_ref() {
                if next == 'm' {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

const RESET: &str = "\x1b[0m";

#[test]
fn the_heading_is_bold() {
    assert_eq!(
        paint_line("fireemu up"),
        format!("\x1b[1mfireemu up{RESET}")
    );
    assert_eq!(
        paint_line("fireemu exec"),
        format!("\x1b[1mfireemu exec{RESET}")
    );
    assert_eq!(
        paint_line("fireemu up (v0.71.2)"),
        format!("\x1b[1mfireemu up (v0.71.2){RESET}")
    );
    assert_eq!(
        paint_line("fireemu exec (v0.71.2)"),
        format!("\x1b[1mfireemu exec (v0.71.2){RESET}")
    );
}

#[test]
fn error_warning_and_note_prefixes_are_red_yellow_and_dim() {
    assert_eq!(
        paint_line("error: bind failed"),
        format!("\x1b[1;31merror:{RESET} bind failed")
    );
    assert_eq!(
        paint_line("warning: slow"),
        format!("\x1b[1;33mwarning:{RESET} slow")
    );
    assert_eq!(
        paint_line("note: reloaded"),
        format!("\x1b[2mnote:{RESET} reloaded")
    );
    assert_eq!(
        paint_line("  note: indented"),
        format!("  \x1b[2mnote:{RESET} indented")
    );
}

#[test]
fn a_listener_row_has_a_cyan_name_a_bold_address_and_a_dim_variable() {
    assert_eq!(
        paint_line("  auth (REST):      127.0.0.1:9099   FIREBASE_AUTH_EMULATOR_HOST=127.0.0.1:9099"),
        format!(
            "  \x1b[36mauth (REST){RESET}:      \x1b[1m127.0.0.1:9099{RESET}   FIREBASE_AUTH_EMULATOR_HOST=127.0.0.1:9099"
        )
    );
}

#[test]
fn a_url_is_bold_and_a_remark_in_parentheses_is_dim() {
    assert_eq!(
        paint_line("  control API:      http://127.0.0.1:1/v1/  (health: /health/live)"),
        format!(
            "  \x1b[36mcontrol API{RESET}:      \x1b[1mhttp://127.0.0.1:1/v1/{RESET}  \x1b[2m(health: /health/live){RESET}"
        )
    );
}

#[test]
fn a_service_that_is_not_started_is_dim_and_a_disabled_one_is_yellow() {
    let dim = "  tasks:            not started (requires a Functions codebase)";
    assert_eq!(paint_line(dim), format!("  \x1b[2m{}{RESET}", &dim[2..]));
    let off =
        "  emulator hub:     disabled (cannot bind 127.0.0.1:0; choose one with --hub-port <n>)";
    assert_eq!(paint_line(off), format!("  \x1b[33m{}{RESET}", &off[2..]));
}

#[test]
fn rules_that_are_not_loaded_are_yellow() {
    assert_eq!(
        paint_line("  firestore rules:  none loaded, so every client request is refused"),
        format!(
            "  \x1b[36mfirestore rules{RESET}:  \x1b[33mnone loaded, so every client request is refused{RESET}"
        )
    );
}

#[test]
fn development_defaults_are_dim() {
    let line = "    auth.mfa.state: ENABLED (default)";
    assert_eq!(paint_line(line), format!("\x1b[2m{line}{RESET}"));
}

#[test]
fn ready_and_shutdown_lines() {
    assert_eq!(
        paint_line("  running command"),
        format!("  \x1b[32mrunning command{RESET}")
    );
    assert_eq!(
        paint_line("shutting down"),
        format!("\x1b[2mshutting down{RESET}")
    );
    assert_eq!(
        paint_line("shutting down (SIGTERM)"),
        format!("\x1b[2mshutting down (SIGTERM){RESET}")
    );
    assert_eq!(
        paint_line("exported to /tmp/x"),
        format!("\x1b[32mexported{RESET} to /tmp/x")
    );
}

#[test]
fn an_environment_assignment_is_left_whole_and_plain() {
    // Scripts read `NAME=value` with a literal pattern; no escape sequence may sit inside it.
    let painted = paint_line(
        "  storage (HTTP):   127.0.0.1:1   FIREBASE_STORAGE_EMULATOR_HOST=127.0.0.1:1   STORAGE_EMULATOR_HOST=http://127.0.0.1:1",
    );
    for token in [
        "FIREBASE_STORAGE_EMULATOR_HOST=127.0.0.1:1",
        "STORAGE_EMULATOR_HOST=http://127.0.0.1:1",
    ] {
        assert!(painted.contains(token), "{token}: {painted:?}");
    }
}

#[test]
fn a_bracketed_source_tag_is_dim() {
    assert_eq!(
        paint_line("[firestore] text search uses fireemu-lexical-v1"),
        format!("\x1b[2m[firestore]{RESET} text search uses fireemu-lexical-v1")
    );
}

#[test]
fn a_line_with_its_own_escape_sequences_is_unchanged() {
    let line = "  auth:             \x1b[35mcoloured\x1b[0m http://127.0.0.1:1";
    assert_eq!(paint_line(line), line);
}

#[test]
fn text_of_no_known_shape_is_unchanged() {
    for line in [
        "",
        "plain text",
        "{\"json\": true}",
        "usage: fireemu init",
        "  indented prose, no label",
    ] {
        assert_eq!(paint_line(line), line);
    }
}

#[test]
fn every_line_of_a_multi_line_text_is_painted_on_its_own() {
    let text = "  app check modes:  auth=x\n  app check callables: the trusted protocol";
    let painted = paint_always(text);
    assert_eq!(painted.lines().count(), 2);
    assert!(painted.lines().all(|line| line.contains("\x1b[36m")));
    assert_eq!(strip_ansi(&painted), text);
}

proptest! {
    #[test]
    fn painting_only_adds_escape_sequences(line in "[ -~]{0,80}") {
        let painted = paint_line(&line);
        prop_assert_eq!(strip_ansi(&painted), line);
    }

    #[test]
    fn painting_a_banner_shaped_line_only_adds_escape_sequences(
        label in "[a-z][a-z .]{0,12}( \\((HTTP|gRPC \\+ REST|WS)\\))?",
        gap in " {1,8}",
        value in "(127\\.0\\.0\\.1:[0-9]{2,5}|http://[a-z0-9.:/]{1,20}|none loaded[ -~]{0,20}|disabled[ -~]{0,20}|[A-Z_]{3,9}=[a-z0-9]{1,6}|[ -~]{0,30})",
    ) {
        let line = format!("  {label}:{gap}{value}");
        prop_assert_eq!(strip_ansi(&paint_line(&line)), line);
    }

    #[test]
    fn an_environment_assignment_is_never_split_by_an_escape_sequence(
        name in "[A-Z][A-Z0-9_]{2,12}",
        value in "[a-z0-9.:/]{1,24}",
        before in "[a-z]{0,6}",
    ) {
        let line = format!("  svc ({before}):  {name}={value}  (note)");
        let token = format!("{name}={value}");
        prop_assert!(paint_line(&line).contains(&token));
    }

    #[test]
    fn a_painted_line_stays_one_line(line in "[ -~]{0,80}") {
        prop_assert!(!paint_line(&line).contains('\n'));
    }
}

/// A writer that fails every write with `error`, after recording what it was given.
struct Failing {
    error: fn() -> std::io::Error,
    seen: Vec<u8>,
}

impl std::io::Write for Failing {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.seen.extend_from_slice(buf);
        Err((self.error)())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_line_reaches_a_working_writer_with_its_newline() {
    let mut out = Vec::new();
    super::write_parts(&mut out, &[b"shutting down", b"\n"], "stdout");
    assert_eq!(out, b"shutting down\n");
}

#[cfg(unix)]
#[test]
fn a_closed_pipe_or_a_hung_up_terminal_drops_the_line_quietly() {
    let gone: [fn() -> std::io::Error; 2] = [
        || std::io::Error::from(std::io::ErrorKind::BrokenPipe),
        // what every write to a hung-up terminal answers (Linux and macOS alike)
        || std::io::Error::from_raw_os_error(rustix::io::Errno::IO.raw_os_error()),
    ];
    for error in gone {
        assert!(super::reader_gone(&error()));
        let mut out = Failing {
            error,
            seen: Vec::new(),
        };
        super::write_parts(&mut out, &[b"shutting down (SIGHUP)", b"\n"], "stdout");
        assert_eq!(out.seen, b"shutting down (SIGHUP)");
    }
}

#[test]
#[should_panic(expected = "failed printing to stderr")]
fn any_other_write_failure_still_panics() {
    let error = || std::io::Error::from(std::io::ErrorKind::PermissionDenied);
    assert!(!super::reader_gone(&error()));
    let mut out = Failing {
        error,
        seen: Vec::new(),
    };
    super::write_parts(&mut out, &[b"x"], "stderr");
}

#[cfg(unix)]
#[test]
fn only_eio_counts_as_a_hung_up_terminal() {
    for errno in [
        rustix::io::Errno::NOSPC,
        rustix::io::Errno::AGAIN,
        rustix::io::Errno::BADF,
    ] {
        let error = std::io::Error::from_raw_os_error(errno.raw_os_error());
        assert!(!super::reader_gone(&error), "{errno:?}");
    }
}
