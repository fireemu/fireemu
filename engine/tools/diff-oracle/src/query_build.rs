// Include the private SDK payload and condition evaluators verbatim, without the HTTP server.
fn main() {
    let path = "../../../firebase-emulator/crates/fireemu-adapter-http/src/remote_config_client.rs";
    println!("cargo:rerun-if-changed={path}");
    let source = std::fs::read_to_string(path).unwrap();
    let section = |start: &str, end: &str| {
        let body = &source[source.find(start).unwrap()..];
        &body[..body.find(end).unwrap()]
    };
    let output = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    std::fs::write(
        output.join("client.rs"),
        format!(
            "{}\n{}",
            section("fn native_json5(", "\n}").to_owned() + "\n}",
            section("fn micro_percentile(", "\n/// The evaluated entries")
                .trim_end_matches(char::is_whitespace)
        ),
    )
    .unwrap();
}
