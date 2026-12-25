//! Content-Disposition of the Storage emulator, copied verbatim from the reference
//! (`crates/fireemu-adapter-http/src/storage.rs`: `rfc5987_encode`, the default disposition of an upload and the
//! header of a media read). Only the surrounding function signatures are new.

/// `storage.rs` `rfc5987_encode`, verbatim.
fn rfc5987_encode(s: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.!~|`^".contains(&b) {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// The default disposition (`storage.rs` around line 1834): the file is the object name after its last '/'.
pub fn default_disposition(name: &str) -> String {
    let file = name.rsplit('/').next().unwrap_or(name);
    format!("inline; filename*=utf-8''{}", rfc5987_encode(file))
}

/// The header of a media read (`storage.rs` around line 4914).
pub fn read_disposition(stored: Option<&str>, name: &str) -> String {
    let filename = name.rsplit('/').next().unwrap_or(name);
    format!(
        "{}; filename*={}",
        stored.map_or("attachment", |stored| stored
            .split_once("; filename*=")
            .map_or(stored, |(kind, _)| kind)),
        rfc5987_encode(filename)
    )
}
