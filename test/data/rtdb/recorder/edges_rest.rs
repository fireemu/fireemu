//! (Recorder copy only.) Runs fireemu-fstar's REST edge cases (the boundaries its mutation testing found unpinned)
//! through the reference's Database, one database per case and profile, so that the recorder writes the requests and
//! answers (RTDB_REC). The trace is test/data/rtdb/rest-edges.trace.
#![allow(clippy::all, clippy::pedantic)]

use fireemu_adapter_database::rest::{Credentials, Database, HttpRequest, RestOptions, RulesMode};
use fireemu_core_database::Path;

const NOW: i64 = 1_792_408_481_564;
const SEED: &str = concat!(
    r#"{"a":{"x":3,"y":"two",".priority":2},"b":{"x":1,".priority":1},"c":{"x":2,"y":"one"},"d":5,"#,
    r#""arr":{"0":"a","1":"b","2":"c"},"gap3":{"0":1,"3":1},"gap4":{"0":1,"4":1},"gap5":{"0":1,"5":1},"#,
    r#""lead":{"0":1,"01":2},"big":{"0":1,"99999999999999999999999":2},"colon":{"0":1,"1:":2},"one":{"1":"x"},"#,
    r#""nine":{"0":1,"9":2,"8":3,"7":4,"6":5,"5":6},"zero":{"0":"z"},"#,
    r#""uni":{"￿":1,"𐀀":2,"😀":3,"a":4,"":5,"߿":6,"ࠀ":7},"#,
    r#""coll":{"Aa":1,"BB":2,"AaAa":3,"BBBB":4,"AaBB":5,"BBAa":6,"C":7}}"#
);

fn hdr(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect()
}

fn send(db: &mut Database, method: &str, target: &str, headers: &[(String, String)], body: &str) {
    let request = HttpRequest {
        method: method.to_owned(),
        target: target.to_owned(),
        headers: headers.to_vec(),
        body: body.as_bytes().to_vec(),
    };
    let _ = db.handle(&request, NOW);
}

/// (method, target, headers, body)
fn cases() -> Vec<(&'static str, String, Vec<(String, String)>, &'static str)> {
    let owner = || hdr(&[("Authorization", "Bearer owner")]);
    let none = Vec::new;
    let mut v: Vec<(&'static str, String, Vec<(String, String)>, &'static str)> = Vec::new();
    // Valueless and empty query pairs, duplicates.
    for t in [
        "/p.json?print", "/p.json?shallow", "/p.json?=x", "/p.json?print=pretty&", "/p.json?&&print=pretty",
        "/p.json?a=1&a=2", "/p.json?print=pretty&print=pretty", "/p.json?a&a", "/p.json?a=&a", "/p.json?x=1&print",
        "/p.json?print=", "/p.json?format", "/p.json?ab", "/p.json?ab=", "/p.json?&", "/p.json?", "/p.json?=",
        "/p.json?print&print=pretty",
    ] {
        v.push(("GET", t.to_owned(), owner(), ""));
    }
    // The `.json` suffix and the inspection and rules routes.
    for t in [
        ".json", "json", "/json", "/.json", "a.json", ".jso", "/p.jsonx", "/p.JSON", ".inspect", ".inspec", "/.inspec",
        "/.inspect", "//.inspect", "/.inspect/", "/.inspect//", "/.inspectx", "/.inspect/a", "/.inspect/a/", "/.inspect.json",
        "/.inspect/a.json", "x.inspect", "/.settings.json", "//.settings/rules.json", "/.settings/rules.json/",
        "//.settings/rules.json//", "/.settings/rules.jso", "/.settingsx.json", "/a/.settings.json", "/.settings",
        "/.settings/rules.json", "/.settings/x.json", "/%2Esettings/rules.json", "/.settings%2Frules.json",
    ] {
        v.push(("GET", t.to_owned(), owner(), ""));
        v.push(("GET", t.to_owned(), none(), ""));
    }
    v.push(("PUT", "/.settings/rules.json/".to_owned(), owner(), r#"{"rules":{}}"#));
    v.push(("DELETE", "/.settings/rules.json".to_owned(), owner(), ""));
    // Case folding of option values and methods.
    for t in [
        "/p.json?print=PRETTY", "/p.json?print=Pretty", "/p.json?print=prettx", "/p.json?print=prett", "/p.json?print=SILENT",
        "/p.json?format=EXPORT", "/p.json?format=exporT", "/p.json?format=exporx", "/p.json?print=pretty%20",
    ] {
        v.push(("GET", t.to_owned(), owner(), ""));
    }
    for t in [
        "/p/w.json?writeSizeLimit=LARGE", "/p/w.json?writeSizeLimit=Large", "/p/w.json?writeSizeLimit=TINY",
        "/p/w.json?writeSizeLimit=unlimitex", "/p/w.json?writeSizeLimit=SMALL", "/p/w.json?writeSizeLimit=MEDIUM",
        "/p/w.json?writeSizeLimit=UNLIMITED", "/p/w.json?writeSizeLimit=",
    ] {
        v.push(("PUT", t.to_owned(), owner(), "1"));
    }
    for m in ["get", "Get", "gET", "put", "Post", "delete", "patcH", "zz", "Z", "`", "{", "@", "[", "GETx", ""] {
        let body = if m.eq_ignore_ascii_case("put") || m.eq_ignore_ascii_case("post") { "1" } else { "" };
        v.push((m, "/p/m.json".to_owned(), owner(), body));
    }
    // Limits and integers.
    for t in [
        "limitToFirst=1/", "limitToFirst=1:", "limitToFirst=", "limitToFirst=+", "limitToFirst=-", "limitToFirst=0",
        "limitToFirst=-1", "limitToFirst=+2", "limitToFirst=4294967295", "limitToFirst=4294967296",
        "limitToFirst=9223372036854775807", "limitToFirst=9223372036854775808", "limitToFirst=-9223372036854775808",
        "limitToFirst=-9223372036854775809", "limitToFirst=/", "limitToFirst=:", "limitToFirst=00", "limitToLast=1",
        "limitToLast=1&limitToFirst=1", "startAt=1", "endAt=1", "equalTo=1", "startAfter=1", "endBefore=1",
    ] {
        v.push(("GET", format!("/p.json?{t}"), owner(), ""));
        v.push(("GET", format!("/p.json?orderBy=%22%24key%22&{t}"), owner(), ""));
        v.push(("GET", format!("/p.json?shallow=true&{t}"), owner(), ""));
    }
    // Bounds with a key.
    for order in ["%22%24key%22", "%22%24value%22", "%22%24priority%22", "%22x%22"] {
        for b in [
            "startAt=%22a%22%20,%22k%22", "startAt=1,%22k%22", "startAt=1,", "startAt=1%20", "startAt=1,%20%22k%22",
            "startAt=1%20,%22k%22", "startAt=1%E3%80%80,%22k%22", "startAt=1%C2%A0,%22k%22", "startAt=1%09,%22k%22",
            "equalTo=1,%22k%22", "endAt=2,%22a%22", "startAt=1,2", "startAt=1,%22k", "startAt=,%22k%22",
            "startAt=%7B%7D", "startAt=%7B%7D,%22k%22", "startAt=null,%22b%22", "startAt=%22a%22", "startAt=a",
            "startAfter=1,%22k%22", "endBefore=3,%22c%22",
        ] {
            v.push(("GET", format!("/p.json?orderBy={order}&{b}"), owner(), ""));
        }
    }
    // Arrays from a query, and shallow pages.
    for node in ["arr", "gap3", "gap4", "gap5", "lead", "big", "colon", "one", "nine", "zero", "uni", "coll", "a", "d"] {
        for q in [
            "orderBy=%22%24key%22&limitToFirst=10", "orderBy=%22%24key%22&limitToFirst=1", "orderBy=%22%24key%22&limitToLast=2",
            "orderBy=%22%24key%22&startAt=%221%22", "shallow=true", "shallow=true&limitToFirst=1", "shallow=true&limitToFirst=2",
            "shallow=true&limitToFirst=3", "shallow=true&limitToFirst=6", "shallow=true&limitToFirst=7",
            "shallow=true&limitToFirst=8", "shallow=true&startAfter=%22a%22", "shallow=true&startAfter=%220%22&limitToFirst=1",
            "format=export", "print=pretty",
        ] {
            v.push(("GET", format!("/p/{node}.json?{q}"), owner(), ""));
        }
    }
    // Attachment names.
    for d in [
        "a%1Fb", "a%20b", "a%7Fb", "a%C2%80b", "a%C2%9Fb", "a%C2%A0b", "a%C2%7Fb", "a%C2", "%C2%9F", "a%C3%80b", "a%22b",
        "a%0Ab", "a%C2%C2%80", "%C2%C2", "a%E2%80%A8b", "", "x.json",
    ] {
        v.push(("GET", format!("/p/d.json?download={d}"), owner(), ""));
    }
    // Credentials.
    for a in [
        "Bearer", "Bearer ", "Bearer x", "Bearer owner", "Bearerowner", "bearer owner", "Bearer  owner", "Basic owner",
        "Bearer ownerx", "Bearer ow",
    ] {
        v.push(("GET", "/p/d.json".to_owned(), hdr(&[("Authorization", a)]), ""));
        v.push(("PUT", "/p/w.json?disableTriggers=true".to_owned(), hdr(&[("Authorization", a)]), "1"));
    }
    for t in [
        "disableTriggers=true", "disableTriggers=true&access_token=owner", "disableTriggers=true&access_token=x",
        "disableTriggers=false", "disableTriggers=TRUE", "disableTriggers=",
    ] {
        v.push(("PUT", format!("/p/w.json?{t}"), none(), "1"));
        v.push(("PUT", format!("/p/w.json?{t}"), owner(), "1"));
        v.push(("GET", format!("/p/w.json?{t}"), none(), ""));
    }
    for a in [
        "", "a", "0", "9", "z", "Z", "A", "/", ":", "`", "{", "@", "[", "a/", "a:", "a`", "a{", "a@", "a[", "null", "owner",
        "Null", "OWNER", "abc123XYZ", "a-b", "a_b", "a.b", "e30.e30.", "e30.e30", "e30.W10.", "e30.e30=.", "e30.eyJzdWIiOiJ1In0.",
        "e30.eyJzdWIiOiJ1In0", "e30.eyJzdWIiOiJ1In0[.", "e30.eyJzdWIiOiJ1In0`.", "e30.eyJzdWIiOiJ1In0@.",
        "e30.eyJzdWIiOiJ1In0{.", "e30.eyJzdWIiOiJ1In0:.", "e30.eyJzdWIiOiJ1In0/.", "e30.eyJzdWIiOiJ1In0-.",
        "e30.eyJzdWIiOiJ1In0_.", "e30.eyJzdWIiOiJ1In0%2B.", "e30.eyJzdWIiOiJ1In0%2F.", "e30.eyJzdWIiOiJ1In0==.",
        "e30.eyJzdWIiOiJaWiJ9.", "e30.eyJzdWIiOiJ6eiJ9.", "e30.eyJzdWIiOiI5OSJ9.", "e30.eyJzdWIiOiIwMCJ9.", ".e30.",
        "e30..", "..", "e30.e30.e30", "e30.e30.x.y",
    ] {
        v.push(("GET", format!("/p/d.json?auth={a}"), none(), ""));
        v.push(("GET", format!("/p/d.json?auth={a}"), hdr(&[("Authorization", "Bearer owner")]), ""));
    }
    let long: String = "a".repeat(128);
    let longer: String = "a".repeat(129);
    v.push(("GET", format!("/p/d.json?auth={long}"), none(), ""));
    v.push(("GET", format!("/p/d.json?auth={longer}"), none(), ""));
    v.push(("GET", "/p/d.json?auth=abc&access_token=owner".to_owned(), none(), ""));
    v.push(("GET", "/p/d.json?access_token=owner&auth_variable_override=null".to_owned(), none(), ""));
    // Streams by Accept.
    for a in [
        "text/event-stream", "TEXT/EVENT-STREAM", "Text/Event-Stream", "text/event-strea", "xtext/event-streamx",
        "text/event-streaM", "text/Event-stream", "application/json, text/event-stream", "text/event", "t",
    ] {
        v.push(("GET", "/p/d.json".to_owned(), hdr(&[("Accept", a), ("Authorization", "Bearer owner")]), ""));
    }
    // Malformed escapes, in the path and the query.
    for t in [
        "/p%4.json", "/p.json?x=%4", "/p%.json", "/p.json?x=%", "/p.json?x=%zz", "/p%zz.json", "/p.json%4", "/p.json%",
        "/p%2.json?x=1", "/p%41.json", "/p%e2%82.json", "/p%e2%82%ac.json", "/p.json?%=1", "/p.json?x%=1",
    ] {
        v.push(("GET", t.to_owned(), owner(), ""));
        v.push(("GET", t.to_owned(), none(), ""));
    }
    // An index on a long child.
    let child: String = "c".repeat(700);
    v.push(("GET", format!("/p.json?orderBy=%22{child}%22&limitToFirst=1"), owner(), ""));
    let child: String = format!("{}/{}", "c".repeat(300), "d".repeat(300));
    v.push(("GET", format!("/p.json?orderBy=%22{child}%22&limitToFirst=1"), owner(), ""));
    v.push(("GET", "/p.json?orderBy=%22%24value%22&limitToFirst=1".to_owned(), owner(), ""));
    v.push(("GET", "/p.json?orderBy=%22y%22&limitToFirst=1".to_owned(), owner(), ""));
    v.push(("GET", "/p.json?orderBy=%22x%2Fy%22&limitToFirst=1".to_owned(), owner(), ""));
    // POST and the push id.
    v.push(("POST", "/p/q.json".to_owned(), owner(), "1"));
    v.push(("POST", "/p/q.json?print=silent".to_owned(), owner(), r#"{"a":1}"#));
    v
}

#[test]
fn edges_rest_cases() {
    if std::env::var("RTDB_EDGES").is_err() {
        return;
    }
    for (method, target, headers, body) in cases() {
        for profile in ["emulator", "strict", "locked"] {
            let strict = profile != "emulator";
            let options = RestOptions {
                rules: if profile == "locked" { RulesMode::DenyAll } else { RulesMode::AllowAll },
                credentials: Credentials { strict, id_tokens: None },
                inspect_needs_owner: strict,
                production_shapes: strict,
                ..RestOptions::default()
            };
            let mut db = Database::new(options, 42);
            db.declare_index("fake-server", &Path::from_keys(["p"]), "x");
            send(&mut db, "PUT", "/p.json", &hdr(&[("Authorization", "Bearer owner")]), SEED);
            send(&mut db, method, &target, &headers, body);
            send(&mut db, "GET", "/p.json?format=export", &hdr(&[("Authorization", "Bearer owner")]), "");
        }
    }
}
