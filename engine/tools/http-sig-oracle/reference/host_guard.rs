//! The DNS-rebinding defence of every product HTTP listener: which `Host` a request may name.
//!
//! A page on a name its owner controls can re-point that name at the developer's loopback
//! address after it loaded. The browser then treats requests to the emulator as same-origin:
//! no `Origin`, and over plain HTTP no Fetch Metadata or `Referer` either. The emulator serves
//! loopback without a credential, so such a page could read (and, through simple requests,
//! drive) local data. What still gives the request away is its `Host`, which names the
//! attacker's domain. The guard admits only names an attacker cannot serve a page from:
//!
//! - no `Host` at all (HTTP/1.0; a browser always sends one);
//! - any IP address literal (IPv4, or bracketed IPv6): a page served from an address is not
//!   a rebinding, and this keeps `10.0.2.2` (the Android emulator), LAN addresses and bridge
//!   addresses working;
//! - `localhost` and names under `.localhost` (RFC 6761, never delegated);
//! - names under `.internal`, reserved by ICANN for private use and never delegated: the
//!   names Docker, Podman, Lima, Colima and `OrbStack` give a container for its host
//!   (`host.docker.internal`, `gateway.docker.internal`, `host.containers.internal`,
//!   `host.lima.internal`, `host.orb.internal`);
//! - names under `.firebaseio.com` and `.firebasedatabase.app`, which the Realtime Database
//!   routes namespaces by, as the official emulator does (Google owns both);
//! - names under `.cloudworkstations.dev`, the preview and port URLs of Firebase Studio and
//!   Cloud Workstations, whose proxy passes the public `Host` through (Google owns the DNS);
//! - names under the special-use suffixes `.test` (RFC 6761), `.local` (mDNS, RFC 6762) and
//!   `.home.arpa` (RFC 8375), which public DNS does not answer, and under `.app.github.dev`, the
//!   forwarded-port URLs of GitHub Codespaces (GitHub owns the DNS; owner decision 2401).
//!   Like `.internal`, the special-use names assume the local name resolution can be trusted:
//!   a malicious local resolver (for example one handed out by DHCP on a public Wi-Fi, which
//!   RFC 8375 section 6.1 notes for `.home.arpa`) or an mDNS peer on the LAN (for `.local`)
//!   can still answer them. `network.allowedHosts` only adds names; no setting removes these
//!   defaults;
//! - with `network.allowNonLoopbackHosts`, single-label names such as a Compose service name
//!   (public DNS answers no single-label name);
//! - the names listed in `network.allowedHosts` (exact, `.suffix` for a domain and its
//!   subdomains, or `*` for any well-formed name).
//!
//! The name is compared without case and without one trailing dot; any valid port passes,
//! because port forwarding changes it. HTTP/2 requests are not checked: no browser speaks
//! cleartext HTTP/2, and gRPC clients name their target, not the listener, in `:authority`.
//! A repeated `Host` is refused rather than resolved to one of its values.
//!
//! The official emulator (firebase-tools) checks no `Host`; this guard is a local-only
//! defence with no production counterpart and applies to both profiles alike.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

/// The longest host name DNS can carry, and so the longest one the guard parses.
const MAX_NAME_BYTES: usize = 253;

/// Names admitted under every policy.
const DEFAULT_NAMES: &[&str] = &["localhost"];

/// Domains whose subdomains are admitted under every policy (the domain itself is not).
const DEFAULT_SUFFIXES: &[&str] = &[
    ".localhost",
    ".internal",
    ".firebaseio.com",
    ".firebasedatabase.app",
    ".cloudworkstations.dev",
    ".test",
    ".local",
    ".home.arpa",
    ".app.github.dev",
];

/// The names every policy admits, for a page that tells a developer what the guard answers.
#[must_use]
pub const fn default_names() -> &'static [&'static str] {
    DEFAULT_NAMES
}

/// The domains whose subdomains every policy admits (the domain itself is not admitted).
#[must_use]
pub const fn default_suffixes() -> &'static [&'static str] {
    DEFAULT_SUFFIXES
}

/// Where the refusal and the warnings send a user: the site page that documents the setting.
pub const DOCS_URL: &str =
    "https://fireemu.github.io/fireemu/guides/ci-and-containers/#host-names-the-emulators-answer";

/// How the refusal names the setting: its file, section and key in both formats.
const SETTING: &str = "network.allowedHosts (allowedHosts in the [network] section of fireemu.toml, or \"network\": {\"allowedHosts\": [...]} in fireemu.json)";

/// One `network.allowedHosts` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AllowedHost {
    /// `*`: every well-formed name.
    Any,
    /// A name, matched exactly (lowercase, without a trailing dot).
    Exact(String),
    /// `.example.com`: the domain and its subdomains (stored with the leading dot).
    Suffix(String),
}

impl AllowedHost {
    /// Parses one entry: `*`, a host name, or a host name with a leading dot.
    ///
    /// # Errors
    /// Why the entry is not one: a port, a scheme, a path, an IP address, a wildcard other
    /// than `*`, or a character outside letters, digits, `-`, `_` and `.`.
    pub fn parse(entry: &str) -> Result<Self, String> {
        if entry == "*" {
            return Ok(Self::Any);
        }
        let (suffix, name) = match entry.strip_prefix('.') {
            Some(rest) => (true, rest),
            None => (false, entry),
        };
        let Some(name) = normalize_name(name) else {
            return Err(format!(
                "{entry:?} is not a host name: write a name without scheme, port or path (letters, digits, '-', '_' and '.'), a name with a leading '.' for a domain and its subdomains, or \"*\""
            ));
        };
        if name.parse::<IpAddr>().is_ok() {
            return Err(format!(
                "{entry:?} is an IP address: every IP address is already admitted"
            ));
        }
        Ok(if suffix {
            Self::Suffix(format!(".{name}"))
        } else {
            Self::Exact(name.into_owned())
        })
    }
}

impl std::fmt::Display for AllowedHost {
    /// The entry as configuration spells it, normalized: `*`, `name` or `.domain`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Any => f.write_str("*"),
            Self::Exact(name) | Self::Suffix(name) => f.write_str(name),
        }
    }
}

/// Which names a listener admits beyond the defaults.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostPolicy {
    allowed: Vec<AllowedHost>,
    single_label: bool,
}

impl HostPolicy {
    /// A policy with the `network.allowedHosts` entries and, when `single_label` (set by
    /// `network.allowNonLoopbackHosts`), single-label names.
    #[must_use]
    pub fn new(allowed: Vec<AllowedHost>, single_label: bool) -> Self {
        Self {
            allowed,
            single_label,
        }
    }

    /// The start-up warnings this policy earns: `*`, and a suffix entry that spans a whole
    /// top-level domain (`.com`), each turn the defence off for every name they cover.
    #[must_use]
    pub fn warnings(&self) -> Vec<String> {
        self.allowed
            .iter()
            .filter_map(|entry| match entry {
                AllowedHost::Any => Some(
                    "warning: network.allowedHosts contains \"*\": every Host is answered, so the DNS-rebinding defence is off".to_owned(),
                ),
                AllowedHost::Suffix(suffix) if !suffix[1..].contains('.') => Some(format!(
                    "warning: network.allowedHosts entry {suffix:?} admits every name under a top-level domain, which any web page can register and rebind; list the exact names instead"
                )),
                AllowedHost::Exact(_) | AllowedHost::Suffix(_) => None,
            })
            .collect()
    }

    fn admits_name(&self, name: &str) -> bool {
        DEFAULT_NAMES.contains(&name)
            || DEFAULT_SUFFIXES.iter().any(|suffix| name.ends_with(suffix))
            || (self.single_label && !name.contains('.'))
            || self.allowed.iter().any(|entry| match entry {
                AllowedHost::Any => true,
                AllowedHost::Exact(exact) => exact == name,
                AllowedHost::Suffix(suffix) => {
                    name.ends_with(suffix.as_str()) || name == &suffix[1..]
                }
            })
    }
}

/// HTTP versions handled by the listener guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpVersion {
    /// Host is optional.
    Http10,
    /// RFC 9112 section 3.2 requires Host.
    Http11,
    /// The guard leaves HTTP/2 authority handling to the service.
    Http2,
}

/// A refused `Host`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostRefusal(RefusalReason);

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum RefusalReason {
    Missing,
    Duplicate,
    InvalidSyntax,
    ForbiddenPolicy,
    Forbidden(String),
}

impl HostRefusal {
    /// HTTP response status for this refusal.
    #[must_use]
    pub const fn status_code(&self) -> u16 {
        match self.0 {
            RefusalReason::Missing | RefusalReason::Duplicate | RefusalReason::InvalidSyntax => 400,
            RefusalReason::ForbiddenPolicy | RefusalReason::Forbidden(_) => 403,
        }
    }

    /// The response message.
    #[must_use]
    pub fn message(&self) -> String {
        let named = match &self.0 {
            RefusalReason::Missing => return "HTTP/1.1 requires a Host header".to_owned(),
            RefusalReason::Duplicate => {
                return "HTTP/1.1 forbids multiple Host headers".to_owned();
            }
            RefusalReason::InvalidSyntax => {
                return "HTTP/1.1 Host or request-target authority has invalid syntax".to_owned();
            }
            RefusalReason::ForbiddenPolicy => "this Host header".to_owned(),
            RefusalReason::Forbidden(name) => format!("Host {name:?}"),
        };
        format!(
            "fireemu does not answer {named}: as a defence against DNS rebinding it answers localhost, IP addresses, names under .internal and the names listed in {SETTING} (single-label names too with network.allowNonLoopbackHosts); see {DOCS_URL}"
        )
    }

    /// The `warning:` line the daemon logs for this refusal.
    #[must_use]
    pub fn warning(&self) -> String {
        let named = match &self.0 {
            RefusalReason::Missing | RefusalReason::Duplicate => {
                return format!("warning: {}", self.message());
            }
            RefusalReason::InvalidSyntax => {
                return "warning: refused a malformed Host header".to_owned();
            }
            RefusalReason::ForbiddenPolicy => "a disallowed Host header".to_owned(),
            RefusalReason::Forbidden(name) => format!("Host {name:?}"),
        };
        format!(
            "warning: refused {named} as a defence against DNS rebinding; if a client of yours uses it, add it to {SETTING} ({DOCS_URL})"
        )
    }

    /// The JSON body of the refusal, in the Google RPC error shape.
    #[must_use]
    pub fn body(&self) -> String {
        let status = match self.0 {
            RefusalReason::Missing | RefusalReason::Duplicate | RefusalReason::InvalidSyntax => {
                "INVALID_ARGUMENT"
            }
            RefusalReason::ForbiddenPolicy | RefusalReason::Forbidden(_) => "PERMISSION_DENIED",
        };
        let code = self.status_code();
        let message = self.message().replace('\\', "\\\\").replace('"', "\\\"");
        format!(
            "{{\"error\":{{\"code\":{code},\"message\":\"{message}\",\"status\":\"{status}\"}}}}"
        )
    }
}

/// Whether a request with these `Host` values may be served. HTTP/2 requests are not
/// checked (see the module documentation).
///
/// # Errors
/// The refusal, when the request must be rejected.
pub fn admits<'a>(
    policy: &HostPolicy,
    version: HttpVersion,
    hosts: impl IntoIterator<Item = &'a [u8]>,
) -> Result<(), HostRefusal> {
    admits_with_authority(policy, version, None, hosts)
}

/// Whether a request with an optional absolute-form `request_authority` and `Host` header
/// values may be served.
///
/// Per RFC 9112 section 3.2 and 3.2.2:
/// - HTTP/1.1 requests lacking `Host`, carrying multiple `Host` fields, or carrying a
///   syntactically invalid `Host` field value are rejected with 400.
/// - When the request-target is in absolute-form (`request_authority` is `Some`), the
///   policy decision uses `request_authority` rather than the `Host` header (an empty or
///   syntactically invalid authority is rejected with 400; a syntactically valid authority
///   outside `policy` is rejected with 403).
///
/// # Errors
/// The refusal, when the request must be rejected.
pub fn admits_with_authority<'a>(
    policy: &HostPolicy,
    version: HttpVersion,
    request_authority: Option<&'a [u8]>,
    hosts: impl IntoIterator<Item = &'a [u8]>,
) -> Result<(), HostRefusal> {
    if version == HttpVersion::Http2 {
        return Ok(());
    }
    let mut hosts = hosts.into_iter();
    let host = hosts.next();
    if hosts.next().is_some() {
        return Err(HostRefusal(RefusalReason::Duplicate));
    }
    if host.is_none() && version == HttpVersion::Http11 {
        return Err(HostRefusal(RefusalReason::Missing));
    }
    if let Some(host_bytes) = host {
        if !is_valid_host_syntax(host_bytes) {
            return Err(HostRefusal(RefusalReason::InvalidSyntax));
        }
    }
    let target = match request_authority {
        Some(auth) => {
            if !is_valid_host_syntax(auth) {
                return Err(HostRefusal(RefusalReason::InvalidSyntax));
            }
            Some(auth)
        }
        None => host,
    };
    let Some(target) = target else {
        return Ok(());
    };
    match parse_authority(target) {
        Some(Authority::Address) => Ok(()),
        Some(Authority::Name(name)) if policy.admits_name(&name) => Ok(()),
        Some(Authority::Name(name)) => {
            Err(HostRefusal(RefusalReason::Forbidden(name.into_owned())))
        }
        None => Err(HostRefusal(RefusalReason::ForbiddenPolicy)),
    }
}

/// Whether `raw` conforms to RFC 9110 section 7.2 `Host = uri-host [ ":" port ]` with a
/// non-empty `uri-host` (RFC 9110 section 4.2.1 requires rejecting an empty host).
fn is_valid_host_syntax(raw: &[u8]) -> bool {
    let Ok(raw) = std::str::from_utf8(raw) else {
        return false;
    };
    if raw.is_empty() {
        return false;
    }
    if let Some(rest) = raw.strip_prefix('[') {
        let Some((literal, suffix)) = rest.split_once(']') else {
            return false;
        };
        if !(suffix.is_empty()
            || suffix
                .strip_prefix(':')
                .is_some_and(|p| p.bytes().all(|b| b.is_ascii_digit())))
        {
            return false;
        }
        return literal.parse::<Ipv6Addr>().is_ok() || is_ipvfuture(literal);
    }
    let (host, port) = match raw.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (raw, None),
    };
    if host.is_empty() {
        return false;
    }
    if let Some(port) = port {
        if !port.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    is_valid_reg_name(host.as_bytes())
}

/// RFC 3986 section 3.2.2 `IPvFuture = "v" 1*HEXDIG "." 1*( unreserved / sub-delims / ":" )`.
fn is_ipvfuture(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 4 || !matches!(bytes[0], b'v' | b'V') {
        return false;
    }
    let mut i = 1;
    let hex_start = i;
    while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
        i += 1;
    }
    if i == hex_start || bytes.get(i) != Some(&b'.') {
        return false;
    }
    i += 1;
    if i >= bytes.len() {
        return false;
    }
    bytes[i..]
        .iter()
        .all(|&b| is_unreserved(b) || is_sub_delim(b) || b == b':')
}

/// RFC 3986 section 3.2.2 `reg-name = *( unreserved / pct-encoded / sub-delims )`.
fn is_valid_reg_name(bytes: &[u8]) -> bool {
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if is_unreserved(b) || is_sub_delim(b) {
            i += 1;
        } else if b == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return false;
            }
            i += 3;
        } else {
            return false;
        }
    }
    true
}

fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

fn is_sub_delim(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'='
    )
}

enum Authority<'a> {
    Address,
    Name(Cow<'a, str>),
}

/// Parses `host[:port]`: an IPv4 literal, a bracketed IPv6 literal or a host name, and a
/// port of plain digits that fits in 16 bits.
fn parse_authority(raw: &[u8]) -> Option<Authority<'_>> {
    let raw = std::str::from_utf8(raw).ok()?;
    if let Some(rest) = raw.strip_prefix('[') {
        let (address, suffix) = rest.split_once(']')?;
        address.parse::<Ipv6Addr>().ok()?;
        return port_suffix_ok(suffix).then_some(Authority::Address);
    }
    let (host, port) = match raw.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (raw, None),
    };
    if let Some(port) = port {
        if !port_ok(port) {
            return None;
        }
    }
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        return Some(Authority::Address);
    }
    normalize_name(host).map(Authority::Name)
}

fn port_suffix_ok(suffix: &str) -> bool {
    suffix.is_empty() || suffix.strip_prefix(':').is_some_and(port_ok)
}

fn port_ok(port: &str) -> bool {
    !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok()
}

/// A host name lowercased and without one trailing dot, when every label is non-empty and
/// holds letters, digits, `-` and `_` only.
fn normalize_name(name: &str) -> Option<Cow<'_, str>> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() || name.len() > MAX_NAME_BYTES {
        return None;
    }
    let mut needs_lowercase = false;
    let mut label_is_empty = true;
    for byte in name.bytes() {
        match byte {
            b'.' if !label_is_empty => label_is_empty = true,
            b'A'..=b'Z' => {
                label_is_empty = false;
                needs_lowercase = true;
            }
            b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' => label_is_empty = false,
            _ => return None,
        }
    }
    if label_is_empty {
        return None;
    }
    Some(if needs_lowercase {
        Cow::Owned(name.to_ascii_lowercase())
    } else {
        Cow::Borrowed(name)
    })
}

static POLICY: RwLock<Option<Arc<HostPolicy>>> = RwLock::new(None);

/// Installs the process's policy, read from its configuration before its listeners serve.
/// One suite runs per process, so the policy is process-wide like the listeners themselves.
pub fn install(policy: HostPolicy) {
    *POLICY.write().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(policy));
}

/// The installed policy, or the default one (no extra names) before any is installed.
#[must_use]
pub fn current() -> Arc<HostPolicy> {
    POLICY
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
        .unwrap_or_default()
}

/// Remembers which refusals were already logged, so each refused name is logged once and a
/// flood of names cannot fill the log or memory.
#[derive(Debug)]
pub struct RefusalLog {
    /// The refusal reasons already logged, and whether the
    /// closing line was logged.
    state: Mutex<(BTreeSet<RefusalReason>, bool)>,
    capacity: usize,
}

impl RefusalLog {
    /// A log that names at most `capacity` distinct refusals.
    #[must_use]
    pub const fn new(capacity: usize) -> Self {
        Self {
            state: Mutex::new((BTreeSet::new(), false)),
            capacity,
        }
    }

    /// The line to log for `refusal`: its warning the first time its name is refused, one
    /// closing line when a new name arrives after `capacity` were logged, and nothing
    /// otherwise.
    pub fn first_warning(&self, refusal: &HostRefusal) -> Option<String> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let (seen, closed) = &mut *state;
        if seen.contains(&refusal.0) || *closed {
            return None;
        }
        if seen.len() >= self.capacity {
            *closed = true;
            return Some(format!(
                "warning: {} Host names were refused; further refused names are not logged",
                self.capacity
            ));
        }
        seen.insert(refusal.0.clone());
        Some(refusal.warning())
    }
}

/// The process's refusal log, read by [`admits_request`].
static REFUSALS: RefusalLog = RefusalLog::new(32);

/// The `Content-Type` of [`HostRefusal::body`].
pub const REFUSAL_CONTENT_TYPE: &str = "application/json; charset=utf-8";

/// [`admits`] against the installed policy.
///
/// # Errors
/// The refusal, when the request must be rejected.
pub fn admits_request<'a>(
    version: HttpVersion,
    hosts: impl IntoIterator<Item = &'a [u8]>,
) -> Result<(), HostRefusal> {
    admits_request_with_authority(version, None, hosts)
}

/// [`admits_with_authority`] against the installed policy.
///
/// # Errors
/// The refusal, when the request must be rejected.
pub fn admits_request_with_authority<'a>(
    version: HttpVersion,
    request_authority: Option<&'a [u8]>,
    hosts: impl IntoIterator<Item = &'a [u8]>,
) -> Result<(), HostRefusal> {
    let verdict = admits_with_authority(&current(), version, request_authority, hosts);
    if let Err(refusal) = &verdict {
        if let Some(line) = REFUSALS.first_warning(refusal) {
            eprintln!("{line}");
        }
    }
    verdict
}
