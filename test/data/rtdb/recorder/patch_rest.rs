//! (Recorder copy only.) Runs fireemu-fstar's PATCH cases (RTDB-6: multi-path updates) through the reference's
//! Database so that the recorder writes the requests and answers (RTDB_REC):
//! - `RTDB_PATCH=1`: hand-picked cases (overlaps, keys, nulls, priorities, server values, ordering, limits, output
//!   options, credentials, namespaces), each in the emulator, strict and locked profiles;
//! - `PATCH_PICT_TSV=<verification/pict/rtdb-patch.tsv>`: one database per PICT row.
//! The trace is test/data/rtdb/rest-patch.trace.
#![allow(clippy::all, clippy::pedantic)]

use fireemu_adapter_database::rest::{Credentials, Database, Handled, HttpRequest, RestOptions, RulesMode};
use fireemu_core_database::Path;

const NOW: i64 = 1_792_408_481_564;
const SEED: &str = concat!(
    r#"{"a":{"x":3,"y":"two",".priority":2},"b":{"x":1,".priority":1},"c":{"x":2,"y":"one"},"d":5,"#,
    r#""arr":{"0":"a","1":"b","2":"c"},"n":{"Aa":1,"BB":2},"f":1.5,"s":"str","t":true}"#
);
const USER: &str = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJ1MSIsImlhdCI6MTc5MjQwODQwMCwiYXVkIjoiZGVtbyJ9.";

type Hdr = Vec<(String, String)>;

fn hdr(pairs: &[(&str, &str)]) -> Hdr {
    pairs.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect()
}

fn owner() -> Hdr {
    hdr(&[("Authorization", "Bearer owner")])
}

fn send(db: &mut Database, method: &str, target: &str, headers: &[(String, String)], body: &str) -> Option<String> {
    let request = HttpRequest {
        method: method.to_owned(),
        target: target.to_owned(),
        headers: headers.to_vec(),
        body: body.as_bytes().to_vec(),
    };
    match db.handle(&request, NOW) {
        Handled::Response { response, .. } => {
            response.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("etag")).map(|(_, v)| v.clone())
        }
        Handled::Stream { .. } => None,
    }
}

fn options(profile: &str) -> RestOptions {
    let strict = profile != "emulator" && profile != "emulator-open";
    RestOptions {
        rules: if profile.ends_with("locked") { RulesMode::DenyAll } else { RulesMode::AllowAll },
        credentials: Credentials { strict, id_tokens: None },
        inspect_needs_owner: strict,
        production_shapes: strict,
        ..RestOptions::default()
    }
}

/// One case: the steps after the seed, each (method, target, headers, body).
type Step = (&'static str, String, Hdr, String);

fn patch(target: &str, body: &str) -> Vec<Step> {
    vec![("PATCH", target.to_owned(), owner(), body.to_owned())]
}

fn cases() -> Vec<Vec<Step>> {
    let mut v: Vec<Vec<Step>> = Vec::new();
    // Bodies that are no object of paths, and keys that are no path.
    for body in [
        "{}", "[]", "[1]", "1", "\"x\"", "null", "true", "{", "{\"a\":1", "{\"a\":1}x", " {\"a\":1} ", "{\"\":1}", "{\"/\":1}",
        "{\"//\":1}", "{\"$x\":1}", "{\"a#\":1}", "{\"a[\":1}", "{\"a]\":1}", "{\"a.b\":1}", "{\"..\":1}", "{\".\":1}",
        "{\"a/../b\":1}", "{\"a/./b\":1}", "{\"\\u0000\":1}", "{\"a\\u0000b\":1}", "{\"a\\u0001\":1}", "{\"a\\u001f\":1}",
        "{\"a\\u007f\":1}", "{\"a\\n\":1}", "{\"a\\ud800\":1}", "{\".info\":1}", "{\".info/x\":1}", "{\"x/.info\":1}",
        "{\".priority\":1}", "{\".value\":1}", "{\".sv\":\"timestamp\"}", "{\"a/.value\":1}", "{\"a/.sv\":1}",
        "{\"a/.priority/x\":1}", "{\"a\":{\"$x\":1}}", "{\"a\":{\"\":1}}", "{\"a\":{\"x/y\":1}}", "{\"a\":{\"x\\u0000\":1}}",
        "{\"ok\":1,\"$bad\":2}", "{\"$bad\":1,\"ok\":2}",
    ] {
        v.push(patch("/p.json", body));
    }
    // Overlaps, siblings and prefixes.
    for body in [
        "{\"a\":1,\"a/x\":2}", "{\"a/x\":1,\"a\":2}", "{\"a\":1,\"/a\":2}", "{\"a/b\":1,\"a//b\":2}", "{\"a/b/\":1,\"a/b\":2}",
        "{\"a/x\":1,\"a/y\":2}", "{\"ab\":1,\"a\":2}", "{\"a\":1,\"ab/c\":2}", "{\"a/x/y\":1,\"a/x\":2}", "{\"a/x\":1,\"a/xy\":2}",
        "{\"q/r/s\":1,\"q/r/t\":2,\"q/u\":3}", "{\"a\":{\"x\":9},\"a/x\":2}", "{\"a/.priority\":3,\"a\":{\"x\":1}}",
        "{\"a/.priority\":3,\"a/x\":7}", "{\"a/.priority\":3,\"a/.priority/\":4}",
    ] {
        v.push(patch("/p.json", body));
    }
    // Nulls, empties and priorities.
    for body in [
        "{\"a\":null}", "{\"missing\":null}", "{\"a/x\":null,\"a/y\":null}", "{\"c/x\":null,\"c/y\":null}",
        "{\"a/x\":null,\"a/y\":null,\"a/.priority\":7}", "{\"b/x\":null,\"b/z\":1}", "{\"a\":{},\"b\":[]}",
        "{\"a\":{\"x\":null}}", "{\"d/q\":1}", "{\"d/.priority\":4}", "{\"a/.priority\":null}", "{\"zz/.priority\":5}",
        "{\"zz/.priority\":null}", "{\"a/.priority\":\"s\"}", "{\"a/.priority\":true}", "{\"a/.priority\":{\"x\":1}}",
        "{\"a/.priority\":2}", "{\"a/.priority\":2.0}", "{\"zz\":{\".value\":1,\".priority\":2}}", "{\"zz\":{\".value\":null}}",
        "{\"zz\":{\".value\":1,\"x\":2}}", "{\"zz\":{\"x\":2,\".value\":1}}", "{\"zz\":{\".priority\":3,\"x\":{\".priority\":4,\"y\":1}}}",
        "{\"zz\":{\".priority\":3}}", "{\"d\":5}", "{\"d\":5.0}", "{\"f\":1.50}", "{\"t\":true,\"s\":\"str\"}",
        "{\"a\":null,\"b\":null,\"c\":null,\"d\":null,\"arr\":null,\"n\":null,\"f\":null,\"s\":null,\"t\":null}",
    ] {
        v.push(patch("/p.json", body));
    }
    // Server values, resolved against the tree before the update.
    for body in [
        "{\"ts\":{\".sv\":\"timestamp\"}}", "{\"d\":{\".sv\":{\"increment\":2}}}", "{\"d\":{\".sv\":{\"increment\":-7.5}}}",
        "{\"f\":{\".sv\":{\"increment\":1}}}", "{\"s\":{\".sv\":{\"increment\":1}}}", "{\"new\":{\".sv\":{\"increment\":2}}}",
        "{\"a/x\":{\".sv\":{\"increment\":1}},\"b/x\":{\".sv\":{\"increment\":1}}}", "{\"x\":{\".sv\":\"bogus\"}}",
        "{\"x\":{\".sv\":{\"increment\":\"1\"}}}", "{\"x\":{\".sv\":{\"increment\":1,\"y\":2}}}", "{\"x\":{\".sv\":{}}}",
        "{\"a/.priority\":{\".sv\":{\"increment\":1}}}", "{\"a/.priority\":{\".sv\":\"timestamp\"}}",
        "{\"x\":{\".sv\":\"timestamp\",\".priority\":1}}", "{\"x\":{\".sv\":\"timestamp\",\"y\":1}}",
        "{\"d\":{\".sv\":{\"increment\":1},\".priority\":{\".sv\":\"timestamp\"}}}", "{\"x\":{\"y\":{\".sv\":\"timestamp\"}}}",
        "{\"x\":[{\".sv\":\"timestamp\"},1]}", "{\"arr/1\":{\".sv\":{\"increment\":1}}}",
        "{\"d\":{\".sv\":{\"increment\":9007199254740993}}}", "{\"x\":{\".value\":{\".sv\":\"timestamp\"}}}",
    ] {
        v.push(patch("/p.json", body));
    }
    // The order of the echo: a Scala map (insertion order up to four keys, hashed from five), gathered by path.
    for body in [
        "{\"k1\":1,\"k2\":2,\"k3\":3,\"k4\":4}", "{\"k4\":4,\"k3\":3,\"k2\":2,\"k1\":1}",
        "{\"k1\":1,\"k2\":2,\"k3\":3,\"k4\":4,\"k5\":5}", "{\"k5\":5,\"k4\":4,\"k3\":3,\"k2\":2,\"k1\":1}",
        "{\"z/b\":1,\"z/a\":2,\"y\":3,\"z/c/d\":4,\"x/q\":5}", "{\"z/b\":1,\"z/a\":2,\"z/c\":3,\"z/d\":4,\"z/e\":5,\"y\":0}",
        "{\"Aa\":1,\"BB\":2,\"AaAa\":3,\"BBBB\":4,\"AaBB\":5,\"BBAa\":6}", "{\"BB\":2,\"Aa\":1,\"BBBB\":4,\"AaAa\":3,\"BBAa\":6,\"AaBB\":5}",
        "{\"n/Aa\":1,\"n/BB\":2,\"n/C\":3,\"n/D\":4,\"n/E\":5}", "{\"n/BB\":1,\"n/Aa\":2,\"n/C\":3,\"n/D\":4,\"n/E\":5}",
        "{\"/m/x\":1,\"m//y\":2,\"m/z/\":3}", "{\"\\ud83d\\ude00\":1,\"\\uffff\":2,\"a\":3,\"\\u00e9\":4,\"\\u0800\":5,\"\\ue000\":6}",
        "{\"a\":1,\"a\":2}", "{\"a\":1,\"b\":2,\"a\":3}", "{\"a\":{\"x\":1,\"x\":2}}", "{\"a\":{\".value\":1,\"x\":2}}",
        "{\"a\":{\"x\":null,\"x\":1}}", "{\"a\":{\"x\":1,\"x\":null}}", "{\"arr/3\":\"d\"}", "{\"q\":[1,2,3]}",
        "{\"q\":{\"0\":1,\"1\":2}}", "{\"r\":{\"b\":1,\"a\":{\"d\":1,\"c\":2}}}", "{\"x\":-0.0,\"y\":1e300,\"z\":12345678901234567890}",
        "{\"s2\":\"a\\u0000b\\u001f\"}",
        "{\"e1\":1,\"e2\":2,\"e3\":3,\"e4\":4,\"e5\":5,\"e6\":6,\"e7\":7,\"e8\":8,\"e9\":9,\"e10\":10,\"e11\":11,\"e12\":12,\"e13\":13,\"e14\":14,\"e15\":15,\"e16\":16,\"e17\":17,\"e18\":18,\"e19\":19,\"e20\":20,\"e21\":21,\"e22\":22,\"e23\":23,\"e24\":24,\"e25\":25,\"e26\":26,\"e27\":27,\"e28\":28,\"e29\":29,\"e30\":30,\"e31\":31,\"e32\":32,\"e33\":33,\"e34\":34,\"e35\":35}",
        "{\"w/e1\":1,\"w/e2\":2,\"w/e3\":3,\"w/e4\":4,\"w/e5\":5,\"w/e6\":6,\"w/e7\":7,\"w/e8\":8,\"w/e9\":9,\"w/e10\":10,\"w/e11\":11,\"w/e12\":12,\"w/e13\":13,\"w/e14\":14,\"w/e15\":15,\"w/e16\":16,\"w/e17\":17,\"w/e18\":18}",
    ] {
        v.push(patch("/p.json", body));
    }
    // Found by mutation testing: paths of different parents sent interleaved, placeholders that resolve against the
    // location itself (`.value`, `.priority`) and child keys as long as those names, and walking into children.
    for body in [
        "{\"a/x\":1,\"b/x\":2,\"a/y\":3}", "{\"m/a\":1,\"n/a\":2,\"m/b\":3,\"n/b\":4,\"o\":5,\"m/c\":6}",
        "{\"q/r/a\":1,\"q/s\":2,\"q/r/b\":3,\"t\":4,\"q/r/c\":5}",
        "{\"d\":{\".value\":{\".sv\":{\"increment\":2}}}}", "{\"a\":{\".priority\":{\".sv\":{\"increment\":1}},\"x\":1}}",
        "{\"a\":{\".value\":{\"x\":{\".sv\":{\"increment\":1}}},\".priority\":{\".sv\":{\"increment\":1}}}}",
        "{\"d\":{\"zzzzzz\":{\".sv\":{\"increment\":1}}}}", "{\"a\":{\"zzzzzzzzz\":{\".sv\":{\"increment\":1}}}}",
        "{\"c\":{\"x\":{\".sv\":{\"increment\":4}}}}", "{\"c\":{\"zz\":{\"q\":{\".sv\":{\"increment\":4}}}}}",
        "{\"a\":{\"x\":{\".sv\":{\"increment\":1}},\".priority\":{\".sv\":{\"increment\":1}}}}",
    ] {
        v.push(patch("/p.json", body));
    }
    // Base paths.
    for (target, body) in [
        ("/.json", "{\"p/a/x\":9}"), ("/.json", "{\"p\":null}"), ("/p/a.json", "{\"x\":9,\"z\":1}"), ("/p/a.json", "{\".priority\":9}"),
        ("/p/a/.priority.json", "{\"x\":1}"), ("/p/a/.priority.json", "{}"), ("/.info.json", "{\"x\":1}"), ("/.info.json", "{}"),
        ("/.info/x.json", "{\"y\":1}"), ("/p/new/deep.json", "{\"x\":1}"), ("/p/d.json", "{\"y\":1}"), ("/p/d.json", "{\"y\":null}"),
        ("/p/a/x.json", "{\"y\":1}"), ("/p//a/.json", "{\"x\":4}"), ("/p/%24x.json", "{\"y\":1}"), ("/p/a%2Fx.json", "{\"y\":1}"),
        ("/p/..json", "{\"y\":1}"), ("/p/a.b.json", "{\"y\":1}"), ("/p/%00.json", "{\"y\":1}"), ("/p/%01.json", "{\"y\":1}"),
        ("/p/missing.json", "{}"), ("/p/missing.json", "{\"x\":null}"), ("/p.json", "{\"a/x\":1}"),
    ] {
        v.push(patch(target, body));
    }
    // Path limits: 768 bytes in all (base `p` plus `/` plus the key), 32 keys deep with the value.
    let key = |n: usize| "k".repeat(n);
    for n in [765usize, 766, 767, 768, 769] {
        v.push(patch("/p.json", &format!("{{\"{}\":1}}", key(n))));
        v.push(patch("/.json", &format!("{{\"{}\":1}}", key(n))));
        v.push(patch("/p.json", &format!("{{\"a/{}\":1}}", key(n.saturating_sub(2)))));
    }
    let deep = |n: usize| (0..n).map(|i| format!("{}", i % 10)).collect::<Vec<_>>().join("/");
    for n in [29usize, 30, 31, 32, 33] {
        v.push(patch("/p.json", &format!("{{\"{}\":1}}", deep(n))));
        v.push(patch("/p.json", &format!("{{\"{}\":{{\"z\":1}}}}", deep(n))));
        v.push(patch(&format!("/p/{}.json", deep(n)), "{\"z\":1}"));
    }
    let nested = |n: usize| {
        let mut s = String::from("1");
        for _ in 0..n {
            s = format!("{{\"v\":{s}}}");
        }
        s
    };
    for n in [29usize, 30, 31, 32] {
        v.push(patch("/p.json", &format!("{{\"w\":{}}}", nested(n))));
    }
    // Output options and headers.
    for (q, h) in [
        ("print=silent", vec![]), ("print=pretty", vec![]), ("format=export", vec![]), ("callback=cb", vec![]),
        ("callback=a.b_$1", vec![]), ("download=f", vec![]), ("download=a.json", vec![]), ("shallow=true", vec![]),
        ("shallow=false", vec![]), ("orderBy=%22%24key%22", vec![]), ("limitToFirst=1", vec![]), ("print=loud", vec![]),
        ("writeSizeLimit=tiny", vec![]), ("writeSizeLimit=small", vec![]), ("writeSizeLimit=medium", vec![]),
        ("writeSizeLimit=large", vec![]), ("writeSizeLimit=unlimited", vec![]), ("writeSizeLimit=bogus", vec![]),
        ("writeSizeLimit=", vec![]), ("timeout=1s", vec![]), ("timeout=bogus", vec![]), ("disableTriggers=true", vec![]),
        ("print=silent&format=export", vec![]), ("print=pretty&callback=cb", vec![]),
        ("", vec![("X-Firebase-ETag", "true")]), ("", vec![("if-match", "abc")]), ("", vec![("if-none-match", "abc")]),
        ("print=silent", vec![("X-Firebase-ETag", "true")]), ("", vec![("X-HTTP-Method-Override", "PATCH")]),
        ("", vec![("Accept", "text/event-stream")]), ("", vec![("Content-Type", "text/plain")]),
    ] {
        let mut headers = owner();
        headers.extend(hdr(&h));
        let target = if q.is_empty() { "/p.json".to_owned() } else { format!("/p.json?{q}") };
        let body = "{\"a/x\":8,\"y\":{\".sv\":\"timestamp\"},\"z\":null}".to_owned();
        v.push(vec![("PATCH", target, headers, body)]);
    }
    // Methods: the override on a POST, lower case, and an empty body.
    v.push(vec![("POST", "/p.json".to_owned(), hdr(&[("Authorization", "Bearer owner"), ("X-HTTP-Method-Override", "PATCH")]), "{\"a/x\":1}".to_owned())]);
    v.push(vec![("patch", "/p.json".to_owned(), owner(), "{\"a/x\":1}".to_owned())]);
    v.push(vec![("PATCH", "/p.json".to_owned(), owner(), String::new())]);
    v.push(vec![("PATCH", "/p.json".to_owned(), owner(), "\u{feff}{\"a\":1}".to_owned())]);
    // Credentials.
    for (q, h) in [
        ("", vec![]), ("", vec![("Authorization", "Bearer x")]), ("access_token=owner", vec![]), ("access_token=x", vec![]),
        ("auth=opaque", vec![]), ("auth=a.b.c", vec![]), ("auth=USER", vec![]), ("auth_variable_override=null", vec![("Authorization", "Bearer owner")]),
        ("auth_variable_override=%7B%22uid%22%3A%22u%22%7D", vec![("Authorization", "Bearer owner")]),
    ] {
        let q = q.replace("USER", USER);
        let target = if q.is_empty() { "/p.json".to_owned() } else { format!("/p.json?{q}") };
        v.push(vec![("PATCH", target, hdr(&h), "{\"a/x\":8,\"zz\":1}".to_owned())]);
    }
    // Namespaces: a write to another namespace leaves this one alone, and the reverse.
    v.push(vec![
        ("PATCH", "/p.json?ns=other-ns".to_owned(), owner(), "{\"a/x\":1,\"q\":2}".to_owned()),
        ("GET", "/p.json?ns=other-ns".to_owned(), owner(), String::new()),
        ("GET", "/p.json".to_owned(), owner(), String::new()),
    ]);
    v.push(vec![
        ("PATCH", "/p.json".to_owned(), hdr(&[("Authorization", "Bearer owner"), ("Host", "other-ns.firebaseio.com")]), "{\"q\":2}".to_owned()),
        ("GET", "/p.json?ns=other-ns".to_owned(), owner(), String::new()),
    ]);
    v.push(vec![("PATCH", "/p.json?ns=Bad_Name!".to_owned(), owner(), "{\"q\":2}".to_owned())]);
    v.push(vec![("PATCH", "/p.json?ns=other-ns".to_owned(), owner(), "{\"../x\":2}".to_owned())]);
    // Sequences: what a refused update leaves, and updates that build on each other.
    v.push(vec![
        ("PATCH", "/p.json".to_owned(), owner(), "{\"a/x\":100,\"b\":{\".sv\":\"bogus\"}}".to_owned()),
        ("PATCH", "/p.json".to_owned(), owner(), "{\"a/x\":100,\"zz/.priority\":1}".to_owned()),
        ("PATCH", "/p.json".to_owned(), owner(), "{\"a/x\":100,\"a\":1}".to_owned()),
        ("PATCH", "/p.json".to_owned(), owner(), "{\"a/x\":100,\"$\":1}".to_owned()),
        ("GET", "/p.json?format=export".to_owned(), owner(), String::new()),
        ("PATCH", "/p.json".to_owned(), owner(), "{\"d\":{\".sv\":{\"increment\":1}},\"e\":{\".sv\":{\"increment\":1}}}".to_owned()),
        ("PATCH", "/p.json".to_owned(), owner(), "{\"d\":{\".sv\":{\"increment\":1}},\"e\":{\".sv\":{\"increment\":1}}}".to_owned()),
        ("PATCH", "/p/a.json".to_owned(), owner(), "{\".priority\":null,\"x\":null,\"y\":null}".to_owned()),
        ("GET", "/p.json?format=export".to_owned(), owner(), String::new()),
    ]);
    v
}

fn run(profile: &str, steps: &[Step]) {
    let mut db = Database::new(options(profile), 42);
    db.declare_index("fake-server", &Path::from_keys(["p"]), "x");
    send(&mut db, "PUT", "/p.json", &owner(), SEED);
    for (method, target, headers, body) in steps {
        send(&mut db, method, target, headers, body);
    }
    send(&mut db, "GET", "/p.json?format=export", &owner(), "");
}

#[test]
fn patch_rest_cases() {
    if std::env::var("RTDB_PATCH").is_err() {
        return;
    }
    for steps in cases() {
        for profile in ["emulator", "strict", "locked"] {
            run(profile, &steps);
        }
    }
}

#[test]
fn patch_rest_pict_rows() {
    let Ok(path) = std::env::var("PATCH_PICT_TSV") else { return };
    let text = std::fs::read_to_string(path).unwrap();
    let mut lines = text.lines();
    let head: Vec<&str> = lines.next().unwrap().split('\t').collect();
    for line in lines {
        let cols: Vec<&str> = line.split('\t').collect();
        let col = |name: &str| cols[head.iter().position(|h| *h == name).unwrap()];
        let mut db = Database::new(options(col("profile")), 42);
        db.declare_index("fake-server", &Path::from_keys(["p"]), "x");
        send(&mut db, "PUT", "/p.json", &owner(), SEED);
        let base = match col("base") {
            "root" => "/",
            "p" => "/p",
            "p-a" => "/p/a",
            "p-d" => "/p/d",
            "p-missing" => "/p/missing",
            _ => "/p/a/.priority",
        };
        let body = match col("entries") {
            "empty" => "{}",
            "one" => r#"{"x":1}"#,
            "siblings" => r#"{"x":1,"y/z":2}"#,
            "five-hashed" => r#"{"k1":1,"k2":2,"k3":3,"k4":4,"k5":5}"#,
            "nested-shared" => r#"{"m/b":1,"m/a":2,"l":3,"m/c/d":4}"#,
            "overlap" => r#"{"x":1,"x/y":2}"#,
            "null-delete" => r#"{"x":null,"a":null}"#,
            "empties-node" => r#"{"a/x":null,"a/y":null}"#,
            "priority-entry" => r#"{"a/.priority":7}"#,
            "priority-absent" => r#"{"zz/.priority":7}"#,
            "value-entry" => r#"{"v":{".value":1,".priority":2}}"#,
            "sv-timestamp" => r#"{"ts":{".sv":"timestamp"}}"#,
            "sv-increment" => r#"{"d":{".sv":{"increment":2}},"x":{".sv":{"increment":1}}}"#,
            "invalid-key" => r#"{"a$":1}"#,
            "info-key" => r#"{".info/x":1}"#,
            "array-body" => "[1,2]",
            "scalar-body" => "5",
            _ => r#"{"x":1,"x":2}"#,
        };
        let mut params: Vec<String> = Vec::new();
        let mut headers: Hdr = Vec::new();
        match col("print") {
            "pretty" => params.push("print=pretty".into()),
            "silent" => params.push("print=silent".into()),
            "export" => params.push("format=export".into()),
            _ => {}
        }
        match col("etag") {
            "x-firebase-etag" => headers.push(("X-Firebase-ETag".into(), "true".into())),
            "if-match" => headers.push(("if-match".into(), "abc".into())),
            "if-none-match" => headers.push(("if-none-match".into(), "abc".into())),
            _ => {}
        }
        match col("auth") {
            "owner" => headers.push(("Authorization".into(), "Bearer owner".into())),
            "bearer-other" => headers.push(("Authorization".into(), "Bearer random123".into())),
            "auth-user" => params.push(format!("auth={USER}")),
            "auth-opaque" => params.push("auth=random".into()),
            _ => {}
        }
        let mut target = if base == "/" { "/.json".to_owned() } else { format!("{base}.json") };
        if !params.is_empty() {
            target = format!("{target}?{}", params.join("&"));
        }
        send(&mut db, "PATCH", &target, &headers, body);
        send(&mut db, "GET", "/p.json?format=export", &owner(), "");
    }
}
