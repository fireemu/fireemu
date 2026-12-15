// Keep protobuf parsing outside this test. tonic owns all header, framing and unary stream decisions.
use bytes::{Buf, Bytes};
use http_body_util::Full;
use std::future::{ready, Ready};
use std::io::{self, BufRead, Read};
use tonic::codec::{Codec, DecodeBuf, Decoder, EncodeBuf, Encoder};
use tonic::server::{Grpc, UnaryService};
use tonic::{Code, Request, Response, Status};

struct IgnoreBody;
impl Codec for IgnoreBody {
    type Encode = ();
    type Decode = ();
    type Encoder = Self;
    type Decoder = Self;
    fn encoder(&mut self) -> Self {
        Self
    }
    fn decoder(&mut self) -> Self {
        Self
    }
}
impl Encoder for IgnoreBody {
    type Item = ();
    type Error = Status;
    fn encode(&mut self, _: (), _: &mut EncodeBuf<'_>) -> Result<(), Status> {
        Ok(())
    }
}
impl Decoder for IgnoreBody {
    type Item = ();
    type Error = Status;
    fn decode(&mut self, src: &mut DecodeBuf<'_>) -> Result<Option<()>, Status> {
        src.advance(src.remaining());
        Ok(Some(()))
    }
}
impl UnaryService<()> for IgnoreBody {
    type Response = ();
    type Future = Ready<Result<Response<()>, Status>>;
    fn call(&mut self, _: Request<()>) -> Self::Future {
        ready(Ok(Response::new(())))
    }
}

fn encoded(headers: &http::HeaderMap) -> &str {
    headers
        .get("grpc-message")
        .map_or("", |v| v.to_str().unwrap())
}

fn main() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let mut input = io::stdin().lock();
    loop {
        let mut header = String::new();
        if input.read_line(&mut header).unwrap() == 0 {
            break;
        }
        let (encoding, len) = header.trim_end().split_once(' ').unwrap();
        let mut body = vec![0; len.parse().unwrap()];
        input.read_exact(&mut body).unwrap();
        let mut req = http::Request::builder().header("content-type", "application/grpc");
        if encoding != "-" {
            req = req.header("grpc-encoding", encoding);
        }
        let req = req.body(Full::new(Bytes::from(body))).unwrap();
        let mut server = Grpc::new(IgnoreBody).max_decoding_message_size(11 * 1024 * 1024);
        let response = rt.block_on(server.unary(IgnoreBody, req));
        let raw = Status::from_header_map(response.headers())
            .unwrap_or_else(|| Status::new(Code::Ok, ""));
        // Mirror serve.rs normalize_transport_status for framing failures. Replacement uses tonic headers again.
        let (code, message, wire) = if raw.code() == Code::OutOfRange
            && raw
                .message()
                .starts_with("Error, decoded message length too large")
        {
            let replacement =
                Status::invalid_argument("Request payload size exceeds the limit: 11534336 bytes.");
            let mut headers = http::HeaderMap::new();
            replacement.add_header(&mut headers).unwrap();
            (
                replacement.code(),
                replacement.message().to_owned(),
                encoded(&headers).to_owned(),
            )
        } else {
            let mut wire = String::new();
            for b in raw.message().bytes() {
                if b == b'%' || !(32..=126).contains(&b) {
                    wire.push_str(&format!("%{b:02X}"));
                } else {
                    wire.push(char::from(b));
                }
            }
            (raw.code(), raw.message().to_owned(), wire)
        };
        println!(
            "{}",
            serde_json::json!([
                raw.code() as i32,
                raw.message(),
                encoded(response.headers()),
                code as i32,
                message,
                wire
            ])
        );
    }
}
