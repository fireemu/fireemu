//! (Recorder copy only.) Runs the rows of fireemu-fstar's verification/pict/rtdb-rest.tsv through the reference's
//! Database, one database per row, so that the recorder writes the requests and answers (RTDB_REC).
#![allow(clippy::all, clippy::pedantic)]

use fireemu_adapter_database::rest::{Credentials, Database, Handled, HttpRequest, RestOptions, RulesMode};
use fireemu_core_database::Path;

const NOW: i64 = 1_792_408_481_564;
const SEED: &str = r#"{"a":{"x":3,"y":"two",".priority":2},"b":{"x":1,".priority":1},"c":{"x":2,"y":"one"},"d":5}"#;
const USER: &str = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJ1MSIsImlhdCI6MTc5MjQwODQwMCwiYXVkIjoiZGVtbyJ9.";

fn send(db: &mut Database, method: &str, target: &str, headers: &[(String, String)], body: &str) -> (u16, Option<String>) {
    let request = HttpRequest {
        method: method.to_owned(),
        target: target.to_owned(),
        headers: headers.to_vec(),
        body: body.as_bytes().to_vec(),
    };
    match db.handle(&request, NOW) {
        Handled::Response { response, .. } => {
            let etag = response.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("etag")).map(|(_, v)| v.clone());
            (response.status, etag)
        }
        Handled::Stream { .. } => (0, None),
    }
}

fn owner() -> Vec<(String, String)> {
    vec![("Authorization".to_owned(), "Bearer owner".to_owned())]
}

fn etag_of(db: &mut Database, target: &str) -> String {
    let mut h = owner();
    h.push(("X-Firebase-ETag".to_owned(), "true".to_owned()));
    send(db, "GET", target, &h, "").1.expect("an ETag")
}

#[test]
fn pict_rest_rows() {
    let Ok(path) = std::env::var("PICT_TSV") else { return };
    let text = std::fs::read_to_string(path).unwrap();
    let mut lines = text.lines();
    let head: Vec<&str> = lines.next().unwrap().split('\t').collect();
    for line in lines {
        let cols: Vec<&str> = line.split('\t').collect();
        let col = |name: &str| cols[head.iter().position(|h| *h == name).unwrap()];
        let strict = col("profile") == "strict";
        let options = RestOptions {
            rules: if col("access") == "locked" { RulesMode::DenyAll } else { RulesMode::AllowAll },
            credentials: Credentials { strict, id_tokens: None },
            inspect_needs_owner: strict || col("access") == "locked",
            production_shapes: strict,
            ..RestOptions::default()
        };
        let mut db = Database::new(options, 42);
        db.declare_index("fake-server", &Path::from_keys(["p"]), "x");
        send(&mut db, "PUT", "/p.json", &owner(), SEED);
        let mut params: Vec<String> = Vec::new();
        let mut headers: Vec<(String, String)> = Vec::new();
        match col("print") {
            "pretty" => params.push("print=pretty".into()),
            "silent" => params.push("print=silent".into()),
            "bad" => params.push("print=loud".into()),
            _ => {}
        }
        match col("shallow") {
            "true" => params.push("shallow=true".into()),
            "false" => params.push("shallow=false".into()),
            _ => {}
        }
        let order = match col("order") {
            "key" => Some("%22%24key%22"),
            "value" => Some("%22%24value%22"),
            "priority" => Some("%22%24priority%22"),
            "child-indexed" => Some("%22x%22"),
            "child-unindexed" => Some("%22y%22"),
            _ => None,
        };
        if let Some(order) = order {
            params.push(format!("orderBy={order}"));
            params.push("limitToFirst=2".into());
        }
        match col("if_match") {
            "current" => headers.push(("if-match".into(), etag_of(&mut db, "/p.json"))),
            "stale" => headers.push(("if-match".into(), etag_of(&mut db, "/p/d.json"))),
            "null-etag" => headers.push(("if-match".into(), etag_of(&mut db, "/missing.json"))),
            "with-etag-header" => headers.push(("X-Firebase-ETag".into(), "true".into())),
            _ => {}
        }
        match col("auth") {
            "owner" => headers.push(("Authorization".into(), "Bearer owner".into())),
            "bearer-other" => headers.push(("Authorization".into(), "Bearer random123".into())),
            "access-token-other" => params.push("access_token=abc".into()),
            "auth-user" => params.push(format!("auth={USER}")),
            "auth-opaque" => params.push("auth=random".into()),
            "auth-malformed" => params.push("auth=a.b.c".into()),
            _ => {}
        }
        let method = col("method");
        let target = if params.is_empty() { "/p.json".to_owned() } else { format!("/p.json?{}", params.join("&")) };
        let body = match method {
            "PUT" => r#"{"z":9}"#,
            "POST" => r#"{"n":"pushed"}"#,
            _ => "",
        };
        send(&mut db, method, &target, &headers, body);
        send(&mut db, "GET", "/p.json?format=export", &owner(), "");
    }
}
