// Compile against unmodified copies of the three std-only reference modules.
#![allow(dead_code)]
extern crate self as fireemu_core_types;
mod cron;
mod env;
mod time;

use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let fields: Vec<_> = line.split('\t').collect();
        let bytes: Vec<_> = fields[1]
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        let source = std::str::from_utf8(&bytes).unwrap();
        match fields[0] {
            "DOTENV" => match env::parse_strict(source) {
                Ok(entries) => {
                    print!("OK");
                    for (key, value) in entries {
                        print!("\t{key}=");
                        for b in value.bytes() {
                            print!("{b:02x}");
                        }
                    }
                    println!();
                }
                Err(_) => println!("ERR"),
            },
            "SCHED_NEXT" => match cron::Schedule::parse(source) {
                Ok(schedule) => {
                    let after = time::LogicalInstant::from_unix_seconds(fields[3].parse().unwrap());
                    match schedule.next_after(after, fields[2].parse().unwrap()) {
                        Some(t) => println!("OK\t{}", t.as_nanos() / 1_000_000_000),
                        None => println!("NONE"),
                    }
                }
                Err(_) => println!("ERR"),
            },
            _ => panic!("bad command"),
        }
    }
}
