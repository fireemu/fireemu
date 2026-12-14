//! Canonical loopback policy boundaries shared by all emulator adapters.

use fireemu_core_session::loopback::{
    authority_is_loopback, origin_is_local, parse_origin_headers, OriginHeader,
};

#[test]
fn authority_policy_is_strict_and_shared_across_loopback_addresses() {
    for authority in [
        "localhost",
        "localhost:0",
        "LOCALHOST:4400",
        "localhost:65535",
        "127.0.0.1",
        "127.0.0.1:0",
        "127.0.0.2:8080",
        "[::1]",
        "[::1]:4400",
        "[::1]:65535",
    ] {
        assert!(authority_is_loopback(authority), "{authority}");
    }

    for authority in [
        "",
        "localhost.",
        "localhost:",
        "localhost:+80",
        "localhost:+0",
        "localhost:-80",
        "localhost:65536",
        "localhost:80a",
        "localhost: 80",
        "localhost:80:80",
        "127.0.0.1:",
        "127.0.0.1:+8080",
        "127.0.0.1:+0",
        "127.0.0.1:-80",
        "127.0.0.1:65536",
        "127.0.0.1:80:80",
        "user@localhost",
        "127.attacker.example",
        "127.0.0.1.attacker.example",
        "[::1",
        "[::1]suffix",
        "[::1]:",
        "[::1]:+80",
        "[::1]:+0",
        "[::1]:-80",
        "[::1]:65536",
        "[::1]:80a",
        "[::1]: 80",
        "[::1]:80:80",
        "::1",
        "0.0.0.0",
        "example.test",
    ] {
        assert!(!authority_is_loopback(authority), "{authority}");
    }
}

#[test]
fn origin_policy_accepts_only_http_loopback_origins_without_url_components() {
    for origin in [
        "http://localhost",
        "http://localhost:0",
        "https://LOCALHOST:4400",
        "http://127.0.0.2:8080",
        "http://127.0.0.1:65535",
        "https://[::1]",
        "https://[::1]:4400/",
    ] {
        assert!(origin_is_local(origin), "{origin}");
    }

    for origin in [
        "null",
        "file://localhost",
        "http://localhost.",
        "http://localhost:",
        "http://localhost:+80",
        "http://localhost:+0",
        "http://localhost:80:80",
        "http://127.0.0.1:+8080",
        "http://127.0.0.1:80a",
        "http://127.0.0.1: 80",
        "http://[::1]:+80",
        "http://[::1]:-80",
        "http://[::1]:65536",
        "http://127.evil",
        "http://127.0.0.1.attacker.example",
        "http://user@localhost",
        "http://localhost/path",
        "http://localhost?query",
        "http://localhost#fragment",
    ] {
        assert!(!origin_is_local(origin), "{origin}");
    }
}

#[test]
fn parse_origin_headers_rejects_non_digit_ports_including_leading_plus() {
    for origin in [
        "http://localhost",
        "http://localhost:65535",
        "http://127.0.0.1:8080",
        "http://[::1]:0",
    ] {
        assert_eq!(
            parse_origin_headers([origin.as_bytes()]),
            OriginHeader::Local(origin),
            "{origin}"
        );
    }

    for origin in [
        "http://localhost:+80",
        "http://localhost:-80",
        "http://localhost:65536",
        "http://localhost: 80",
        "http://127.0.0.1:+8080",
        "http://[::1]:",
        "http://[::1]:+0",
        "http://[::1]:80a",
        "http://[::1]:80:80",
    ] {
        assert_eq!(
            parse_origin_headers([origin.as_bytes()]),
            OriginHeader::Forbidden,
            "{origin}"
        );
    }
}
