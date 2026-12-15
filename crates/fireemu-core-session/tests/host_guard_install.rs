//! The process-wide `Host` policy: the default before any is installed, and the installed one
//! after. One test in its own binary, because the policy is process-wide.

use fireemu_core_session::host_guard::{
    admits_request, current, install, AllowedHost, HostPolicy,
    HttpVersion::{Http11, Http2},
};

#[test]
fn the_installed_policy_is_the_one_every_listener_reads() {
    assert_eq!(*current(), HostPolicy::default());
    assert!(admits_request(Http11, [b"localhost:9199".as_slice()]).is_ok());
    assert!(admits_request(Http11, [b"evil.example".as_slice()]).is_err());
    assert!(admits_request(Http11, [b"site.example".as_slice()]).is_err());
    assert!(admits_request(Http2, [b"evil.example".as_slice()]).is_ok());

    let policy = HostPolicy::new(vec![AllowedHost::parse("site.example").unwrap()], true);
    install(policy.clone());
    assert_eq!(*current(), policy);
    assert!(admits_request(Http11, [b"site.example:9199".as_slice()]).is_ok());
    assert!(admits_request(Http11, [b"fireemu".as_slice()]).is_ok());
    assert!(admits_request(Http11, [b"evil.example".as_slice()]).is_err());

    install(HostPolicy::new(vec![AllowedHost::Any], false));
    let refusal = admits_request(Http11, []).expect_err("HTTP/1.1 requires Host");
    assert_eq!(refusal.status_code(), 400);
    assert!(refusal.body().contains(r#""code":400"#));
    assert!(refusal.body().contains("INVALID_ARGUMENT"));
}
