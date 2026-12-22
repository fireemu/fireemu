use std::io::{self, BufRead};

pub fn run() -> io::Result<()> {
    for line in io::stdin().lock().lines() {
        let value: serde_json::Value = serde_json::from_str(&line?)?;
        println!("{}", serde_json::to_string(&serde_json::to_string_pretty(&value)?)?);
    }
    Ok(())
}
