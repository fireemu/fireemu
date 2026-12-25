//! The TOML branch of `parse_config_text` in the reference `crates/fireemu/src/main.rs` (0.79.3),
//! with the file path printed as the empty string so diagnostics start at the position.

/// Mirrors `std::fs::read_to_string` followed by the TOML branch of `parse_config_text`.
pub fn run(bytes: &[u8]) -> Result<serde_json::Value, String> {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Err("config is not UTF-8".to_owned());
    };
    let value: toml::Value = toml::from_str(text).map_err(|error| {
        let position = error
            .span()
            .and_then(|span| text.get(..span.start))
            .map(|before| {
                let line = before.bytes().filter(|byte| *byte == b'\n').count() + 1;
                let column = before.rsplit('\n').next().unwrap_or("").chars().count() + 1;
                format!(":{line}:{column}")
            })
            .unwrap_or_default();
        format!("{position}: {}", diagnostic_text(error.message()))
    })?;
    if value.get("schemaVersion").is_none() {
        return Err(": a TOML configuration must set schemaVersion = 1 (firebase.json is JSON only)".to_owned());
    }
    let mut pending = vec![(String::new(), &value)];
    while let Some((key, value)) = pending.pop() {
        match value {
            toml::Value::Datetime(_) => {
                return Err(format!(
                    ": {}: TOML datetime values are not supported; use a quoted string",
                    diagnostic_text(&key)
                ))
            }
            toml::Value::Float(number) if !number.is_finite() => {
                return Err(format!(": {}: non-finite TOML numbers are not supported", diagnostic_text(&key)))
            }
            toml::Value::Table(table) => pending.extend(table.iter().map(|(name, value)| {
                let name = if !name.is_empty()
                    && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
                {
                    name.clone()
                } else {
                    toml::Value::String(name.clone()).to_string()
                };
                (if key.is_empty() { name } else { format!("{key}.{name}") }, value)
            })),
            toml::Value::Array(array) => {
                pending.extend(array.iter().enumerate().map(|(index, value)| (format!("{key}[{index}]"), value)));
            }
            _ => {}
        }
    }
    serde_json::to_value(value).map_err(|error| format!(": {error}"))
}

/// `write_diagnostic_text` from the reference: escapes controls and format characters only.
fn diagnostic_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        if character.is_control()
            || matches!(
                character,
                '\u{ad}'
                    | '\u{600}'..='\u{605}'
                    | '\u{61c}'
                    | '\u{6dd}'
                    | '\u{70f}'
                    | '\u{890}'..='\u{891}'
                    | '\u{8e2}'
                    | '\u{180e}'
                    | '\u{200b}'..='\u{200f}'
                    | '\u{202a}'..='\u{202e}'
                    | '\u{2060}'..='\u{2064}'
                    | '\u{2066}'..='\u{206f}'
                    | '\u{feff}'
                    | '\u{fff9}'..='\u{fffb}'
                    | '\u{110bd}'
                    | '\u{110cd}'
                    | '\u{13430}'..='\u{1343f}'
                    | '\u{1bca0}'..='\u{1bca3}'
                    | '\u{1d173}'..='\u{1d17a}'
                    | '\u{e0001}'
                    | '\u{e0020}'..='\u{e007f}'
            )
        {
            out.extend(character.escape_debug());
        } else {
            out.push(character);
        }
    }
    out
}
