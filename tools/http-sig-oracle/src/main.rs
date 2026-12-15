#[allow(dead_code)]
mod storage_form {
    use std::collections::BTreeMap;
    include!("../../conformance-oracle/src/storage_form.rs");

    pub fn diagnostic(ct: &str, body: &[u8]) -> String {
        parse_form_data(ct, body).err().unwrap_or_default()
    }
}

#[path = "../../conformance-oracle/src/hosting_range.rs"]
mod hosting_range;
mod hyper_framing;
use std::io::{self, Read};
fn main() {
    let mut b = vec![];
    io::stdin().read_to_end(&mut b).unwrap();
    match std::env::args().nth(1).unwrap().as_str() {
        "v4" => v4(&b),
        "http1-batch" => hyper_framing::batch(&b),
        "range" => {
            use hosting_range::RangeOutcome::*;
            let size = std::env::args().nth(2).unwrap().parse().unwrap();
            match hosting_range::range(Some(std::str::from_utf8(&b).unwrap()), size) {
                Whole => print!("200"),
                Unsatisfiable => print!("416"),
                Partial { start, end } => print!("206 {start} {end}"),
            }
        }
        "date" => match httpdate::parse_http_date(std::str::from_utf8(&b).unwrap()) {
            Ok(t) => print!("{}", httpdate::fmt_http_date(t)),
            Err(_) => print!("invalid"),
        },
        "form-error" => {
            let ct = std::env::args().nth(2).unwrap();
            print!("{}", storage_form::diagnostic(&ct, &b));
        }
        "form" => {
            let ct = std::env::args().nth(2).unwrap();
            let stream = futures_util::stream::iter([Ok::<_, io::Error>(b)]);
            let mut m = multer::Multipart::new(stream, multer::parse_boundary(ct).unwrap());
            tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap()
                .block_on(async {
                    let mut result = String::new();
                    loop {
                        match m.next_field().await {
                            Ok(Some(p)) => {
                                result.push_str(p.name().unwrap());
                                result.push('=');
                                match p.text().await {
                                    Ok(v) => result.push_str(&v),
                                    Err(_) => return print!("invalid"),
                                }
                                result.push('\n');
                            }
                            Ok(None) => return print!("{result}"),
                            Err(_) => return print!("invalid"),
                        }
                    }
                });
        }
        "http" => {
            let mut h = [httparse::EMPTY_HEADER; 64];
            let mut r = httparse::Request::new(&mut h);
            let n = r.parse(&b).unwrap().unwrap();
            println!(
                "{} {} {}",
                r.method.unwrap(),
                r.path.unwrap(),
                r.version.unwrap()
            );
            for field in r.headers.iter() {
                println!(
                    "{}={}",
                    field.name,
                    std::str::from_utf8(field.value).unwrap()
                );
            }
            let mut body = &b[n..];
            if r.headers.iter().any(|h| h.name == "Transfer-Encoding") {
                loop {
                    let (skip, len) = httparse::parse_chunk_size(body).unwrap().unwrap();
                    if len == 0 {
                        break;
                    }
                    print!(
                        "{}",
                        std::str::from_utf8(&body[skip..skip + len as usize]).unwrap()
                    );
                    body = &body[skip + len as usize + 2..];
                }
            } else {
                print!("{}", std::str::from_utf8(body).unwrap());
            }
        }
        _ => panic!(),
    }
}

extern crate self as fireemu_core_types;
include!(concat!(env!("OUT_DIR"), "/reference.rs"));

fn v4(input: &[u8]) {
    use storage_signature::{verify_v4, SignedRequest, SignerKeys, Verdict};
    let mut keys = SignerKeys::default();
    keys.add_file_contents(include_bytes!("../../../test/external/gcs-v4/public.pem"))
        .unwrap();
    let mut lines = std::str::from_utf8(input).unwrap().lines();
    let method = lines.next().unwrap();
    let path = lines.next().unwrap();
    let query = lines.next().unwrap();
    let headers = lines
        .map(|line| {
            let (key, value) = line.split_once(':').unwrap();
            (key.to_owned(), vec![value.to_owned()])
        })
        .collect();
    let request = SignedRequest {
        method,
        path,
        query,
        headers: &headers,
    };
    print!(
        "{}",
        match verify_v4(&keys, &request) {
            Verdict::Valid => "valid",
            Verdict::Mismatch { .. } => "mismatch",
            Verdict::NotV4 => "absent",
        }
    );
}
