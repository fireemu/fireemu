//! The oracle of the differential test of native/base/femu_dec2flt (test/dec2flt_diff.c).
//!
//! Reads one text per line from stdin and writes, per line, Rust's `str::parse::<f64>` and `str::parse::<f32>` of it
//! as bit patterns (`-` for an error), then the text: `<f64 bits hex|-> <f32 bits hex|-> <text>`.
use std::io::{BufRead, BufWriter, Write};

fn main() {
    let stdin = std::io::stdin();
    let mut input = stdin.lock();
    let stdout = std::io::stdout();
    let mut out = BufWriter::with_capacity(1 << 20, stdout.lock());
    let mut line = Vec::new();
    loop {
        line.clear();
        if input.read_until(b'\n', &mut line).expect("read stdin") == 0 {
            break;
        }
        if line.last() == Some(&b'\n') {
            line.pop();
        }
        let text = std::str::from_utf8(&line).ok();
        match text.and_then(|t| t.parse::<f64>().ok()) {
            Some(v) => write!(out, "{:016x} ", v.to_bits()),
            None => write!(out, "- "),
        }
        .expect("write");
        match text.and_then(|t| t.parse::<f32>().ok()) {
            Some(v) => write!(out, "{:08x} ", v.to_bits()),
            None => write!(out, "- "),
        }
        .expect("write");
        out.write_all(&line).expect("write");
        out.write_all(b"\n").expect("write");
    }
    out.flush().expect("flush");
}
