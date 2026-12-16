use std::io::{self, BufRead};

#[path = "own_auth.rs"]
mod auth;
#[path = "own_event.rs"]
mod event;
#[path = "own_rtdb.rs"]
mod rtdb;

pub fn run(grammar: &str) {
    let parse = match grammar {
        "auth" => auth::parse,
        "event" => event::parse,
        "rtdb" => rtdb::parse,
        _ => panic!("unknown grammar"),
    };
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        assert_eq!(line.len() % 2, 0);
        let bytes: Vec<u8> = (0..line.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
            .collect();
        println!("{}", parse(std::str::from_utf8(&bytes).unwrap()));
    }
}
