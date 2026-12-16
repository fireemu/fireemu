const MAX_MULTIPART_BOUNDARY_LEN: usize = 70;
/// Ranges of the parts of a multipart body (headers parsed, content borrowed as a range).
type MultipartPart = (BTreeMap<String, String>, std::ops::Range<usize>);

fn split_multipart_parts(body: &[u8], delimiter: &[u8]) -> Result<Vec<MultipartPart>, ()> {
    let mut parts: Vec<MultipartPart> = Vec::new();
    let Some(mut cursor) = find_delimiter(body, 0, delimiter) else {
        return Err(());
    };
    loop {
        let after = cursor + delimiter.len();
        if body.get(after..after + 2) == Some(b"--") {
            break;
        }
        // Skip the line break after the delimiter line.
        let mut p = after;
        if body.get(p) == Some(&b'\r') {
            p += 1;
        }
        if body.get(p) == Some(&b'\n') {
            p += 1;
        }
        let Some(next) = find_delimiter(body, p, delimiter) else {
            return Err(());
        };
        let mut end = next;
        if body[p..end].ends_with(b"\r\n") {
            end -= 2;
        } else if body[p..end].ends_with(b"\n") {
            end -= 1;
        }
        let (headers, content_start) = split_headers(&body[p..end]);
        parts.push((headers, (p + content_start)..end));
        cursor = next;
    }
    if parts.is_empty() {
        return Err(());
    }
    Ok(parts)
}

/// Position of the next delimiter at or after `from` that starts a line.
fn find_delimiter(body: &[u8], from: usize, delimiter: &[u8]) -> Option<usize> {
    // A delimiter line begins at the body start or immediately after a '\n', so only those
    // offsets are candidates. Walking newline-to-newline visits each byte a bounded number of
    // times -- O(N) -- rather than testing the delimiter at every offset, which is O(N*M): a
    // body of pure delimiter bytes used to make every offset match, get rejected for not
    // starting a line, and advance by a single byte, burning minutes of CPU on one
    // unauthenticated request (S-3).
    let mut from = from;
    if let Some(&marker) = delimiter.first() {
        for chunk in body.get(from..)?.chunks_exact(128) {
            // A line-break byte may be in the previous block.
            let starts_on_line =
                chunk[0] == marker && (from == 0 || body.get(from - 1) == Some(&b'\n'));
            if starts_on_line
                || (chunk.contains(&marker)
                    && chunk.contains(&b'\n')
                    && chunk.windows(2).any(|pair| pair == [b'\n', marker]))
            {
                break;
            }
            from += chunk.len();
        }
    }
    let mut pos = if from == 0 || body.get(from.wrapping_sub(1)) == Some(&b'\n') {
        from
    } else {
        next_line_start(body, from)?
    };
    loop {
        if pos + delimiter.len() <= body.len() && &body[pos..pos + delimiter.len()] == delimiter {
            // A delimiter line is the delimiter followed by `--`, a line break or the end.
            let after = pos + delimiter.len();
            let line_end = matches!(body.get(after), None | Some(b'\r' | b'\n'))
                || (body.get(after..after + 2) == Some(b"--") && {
                    // Closing delimiter: optional transport padding, then a line break or
                    // the end of the body.
                    let mut q = after + 2;
                    while matches!(body.get(q), Some(b' ' | b'\t')) {
                        q += 1;
                    }
                    matches!(body.get(q), None | Some(b'\r' | b'\n'))
                });
            if line_end {
                return Some(pos);
            }
        }
        pos = next_line_start(body, pos)?;
    }
}

/// The index just after the next `'\n'` at or after `from`, or `None` when there is none.
/// Each call only moves forward, so a scan driven by it is linear in the body length.
fn next_line_start(body: &[u8], from: usize) -> Option<usize> {
    body.get(from..)?
        .iter()
        .position(|&b| b == b'\n')
        .map(|i| from + i + 1)
}

// A match cannot start in a block without the needle's first byte. Leave the
// subsequent bounded line or separator search untouched once a block can match.
fn leading_bytes_without(haystack: &[u8], marker: u8) -> usize {
    const BLOCK: usize = 128;
    haystack
        .chunks_exact(BLOCK)
        .take_while(|chunk| !chunk.contains(&marker))
        .count()
        * BLOCK
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let marker = *needle.first()?;
    let start = leading_bytes_without(haystack, marker);
    haystack[start..]
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|offset| start + offset)
}

/// Part headers and the offset of the part content inside `part`.
fn split_headers(part: &[u8]) -> (BTreeMap<String, String>, usize) {
    let sep = find(part, b"\r\n\r\n")
        .map(|i| (i, 4))
        .or_else(|| find(part, b"\n\n").map(|i| (i, 2)));
    match sep {
        Some((i, n)) => {
            let text = String::from_utf8_lossy(&part[..i]);
            let headers = text
                .lines()
                .filter_map(|l| l.split_once(':'))
                .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
                .collect();
            (headers, i + n)
        }
        None => (BTreeMap::new(), 0),
    }
}

/// One parsed part of a `multipart/form-data` body (the XML-ish POST upload).
enum FormPart {
    Field {
        name: String,
        value: String,
    },
    File {
        content_type: Option<String>,
        data: std::ops::Range<usize>,
    },
}

fn parse_form_data(content_type: &str, body: &[u8]) -> Result<Vec<FormPart>, String> {
    let Some(boundary) = content_type
        .split(';')
        .map(str::trim)
        .find_map(|p| p.strip_prefix("boundary="))
        .map(|b| b.trim_matches('"').trim_matches('\'').to_owned())
    else {
        return Err(format!("Bad content type. {content_type}"));
    };
    if boundary.len() > MAX_MULTIPART_BOUNDARY_LEN {
        return Err("multipart boundary is too long".to_owned());
    }
    let delimiter = format!("--{boundary}").into_bytes();
    let parts = split_multipart_parts(body, &delimiter).map_err(|()| {
        "Failed to parse multipart part: Missing header-body separator.".to_owned()
    })?;
    let mut out = Vec::new();
    for (headers, range) in parts {
        let disposition = headers
            .get("content-disposition")
            .cloned()
            .unwrap_or_default();
        let param = |name: &str| {
            disposition.split(';').map(str::trim).find_map(|p| {
                p.strip_prefix(&format!("{name}="))
                    .map(|v| v.trim_matches('"').to_owned())
            })
        };
        let name = param("name").ok_or_else(|| {
            "Failed to parse multipart form-data. Missing 'name' in Content-Disposition header."
                .to_owned()
        })?;
        if param("filename").is_some() {
            out.push(FormPart::File {
                content_type: headers.get("content-type").cloned(),
                data: range,
            });
        } else {
            let value = String::from_utf8_lossy(&body[range]).into_owned();
            out.push(FormPart::Field { name, value });
        }
    }
    Ok(out)
}
