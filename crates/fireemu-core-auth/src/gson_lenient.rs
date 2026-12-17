//! Gson 2.11.0 lenient `JsonParser.parseString` reader for Firebase Auth `customAttributes`.
//!
//! Firebase Identity Platform validates `customAttributes` with Gson 2.11.0's
//! `JsonParser.parseString(input).getAsJsonObject()` (lenient mode for reading the element,
//! restored to legacy-strict to reject trailing tokens) and stores the original input text
//! verbatim (recorded in `AUTH-CUSTOM-ATTRS-20261215` and `auth-custom-attrs-lenient-20261217`).
//!
//! Positions are tracked in UTF-16 code units so line numbers, column numbers, `JSONPaths`, and
//! exception messages match Gson 2.11.0 verbatim. The tree builder uses an explicit heap stack so
//! deeply nested arrays/objects never overflow the Rust call stack.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::claims::ClaimValue;

const TROUBLESHOOTING_URL: &str =
    "https://github.com/google/gson/blob/main/Troubleshooting.md#malformed-json";

/// Failure returned by [`parse_json_object`] matching Gson 2.11.0 exception text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GsonParseError {
    /// Syntax error (`java.io.EOFException: ...` or `com.google.gson.stream.MalformedJsonException: ...`).
    Syntax(String),
    /// Valid Gson value that is not a JSON object (`Not a JSON Object: ...`).
    NotAnObject(String),
}

impl GsonParseError {
    /// Returns the Gson exception message (without the `INVALID_CLAIMS : ` prefix).
    #[must_use]
    pub fn message(&self) -> &str {
        match self {
            Self::Syntax(msg) | Self::NotAnObject(msg) => msg,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum GsonValue {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<GsonValue>),
    Object(Vec<(String, GsonValue)>),
}

impl Drop for GsonValue {
    fn drop(&mut self) {
        let mut stack = Vec::new();
        match self {
            Self::Array(items) => stack.append(items),
            Self::Object(entries) => {
                stack.extend(entries.drain(..).map(|(_, v)| v));
            }
            _ => return,
        }
        while let Some(mut node) = stack.pop() {
            match &mut node {
                Self::Array(items) => stack.append(items),
                Self::Object(entries) => {
                    stack.extend(entries.drain(..).map(|(_, v)| v));
                }
                _ => {}
            }
        }
    }
}

impl GsonValue {
    fn write_gson_json(&self, out: &mut String) {
        enum Step<'a> {
            Value(&'a GsonValue),
            Str(&'a str),
            Key(&'a str),
        }
        let mut stack: Vec<Step<'_>> = vec![Step::Value(self)];
        while let Some(step) = stack.pop() {
            match step {
                Step::Str(s) => out.push_str(s),
                Step::Key(k) => {
                    write_gson_string(out, k);
                    out.push(':');
                }
                Step::Value(Self::Null) => out.push_str("null"),
                Step::Value(Self::Bool(b)) => out.push_str(if *b { "true" } else { "false" }),
                Step::Value(Self::Number(raw)) => out.push_str(raw),
                Step::Value(Self::String(s)) => write_gson_string(out, s),
                Step::Value(Self::Array(items)) => {
                    out.push('[');
                    stack.push(Step::Str("]"));
                    for (i, item) in items.iter().enumerate().rev() {
                        stack.push(Step::Value(item));
                        if i > 0 {
                            stack.push(Step::Str(","));
                        }
                    }
                }
                Step::Value(Self::Object(entries)) => {
                    out.push('{');
                    stack.push(Step::Str("}"));
                    for (i, (k, v)) in entries.iter().enumerate().rev() {
                        stack.push(Step::Value(v));
                        stack.push(Step::Key(k));
                        if i > 0 {
                            stack.push(Step::Str(","));
                        }
                    }
                }
            }
        }
    }

    fn into_claim_value(self) -> ClaimValue {
        enum Build {
            List {
                remaining: std::vec::IntoIter<GsonValue>,
                done: Vec<ClaimValue>,
            },
            Map {
                remaining: std::vec::IntoIter<(String, GsonValue)>,
                current_key: Option<String>,
                done: BTreeMap<String, ClaimValue>,
            },
        }
        let scalar = |mut val: Self| -> Result<ClaimValue, Build> {
            match &mut val {
                Self::Null => Ok(ClaimValue::Null),
                Self::Bool(b) => Ok(ClaimValue::Bool(*b)),
                Self::Number(raw) => {
                    if raw != "-0" {
                        if let Ok(i) = raw.parse::<i64>() {
                            return Ok(ClaimValue::Int(i));
                        }
                    }
                    if let Ok(f) = raw.parse::<f64>() {
                        if f.is_finite() {
                            return Ok(ClaimValue::Float(f));
                        }
                    }
                    Ok(ClaimValue::String(std::mem::take(raw)))
                }
                Self::String(s) => Ok(ClaimValue::String(std::mem::take(s))),
                Self::Array(items) => {
                    let owned = std::mem::take(items);
                    let len = owned.len();
                    Err(Build::List {
                        remaining: owned.into_iter(),
                        done: Vec::with_capacity(len),
                    })
                }
                Self::Object(entries) => {
                    let owned = std::mem::take(entries);
                    Err(Build::Map {
                        remaining: owned.into_iter(),
                        current_key: None,
                        done: BTreeMap::new(),
                    })
                }
            }
        };

        let mut stack: Vec<Build> = match scalar(self) {
            Ok(cv) => return cv,
            Err(frame) => vec![frame],
        };
        loop {
            let next_val = match stack.last_mut().expect("stack non-empty") {
                Build::List { remaining, .. } => remaining.next(),
                Build::Map {
                    remaining,
                    current_key,
                    ..
                } => remaining.next().map(|(k, v)| {
                    *current_key = Some(k);
                    v
                }),
            };
            let completed = if let Some(val) = next_val {
                match scalar(val) {
                    Ok(cv) => cv,
                    Err(frame) => {
                        stack.push(frame);
                        continue;
                    }
                }
            } else {
                match stack.pop().expect("stack non-empty") {
                    Build::List { done, .. } => ClaimValue::List(done),
                    Build::Map { done, .. } => ClaimValue::Map(done),
                }
            };
            match stack.last_mut() {
                None => return completed,
                Some(Build::List { done, .. }) => done.push(completed),
                Some(Build::Map {
                    current_key, done, ..
                }) => {
                    let k = current_key.take().expect("map key set");
                    done.insert(k, completed);
                }
            }
        }
    }
}

/// Formats a string exactly like Gson's `JsonWriter` (`htmlSafe = false`).
fn write_gson_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\x08' => out.push_str("\\b"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\x0c' => out.push_str("\\f"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope {
    EmptyArray,
    NonEmptyArray,
    EmptyObject,
    DanglingName,
    NonEmptyObject,
    EmptyDocument,
    NonEmptyDocument,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Peeked {
    None,
    BeginObject,
    EndObject,
    BeginArray,
    EndArray,
    True,
    False,
    Null,
    SingleQuoted,
    DoubleQuoted,
    SingleQuotedName,
    DoubleQuotedName,
    UnquotedName,
    Unquoted,
    Number,
    Eof,
}

struct Reader {
    buf: Vec<u16>,
    pos: usize,
    line_number: usize,
    line_start: usize,
    lenient: bool,
    peeked: Peeked,
    peeked_number_len: usize,
    stack: Vec<Scope>,
    path_names: Vec<Option<String>>,
    path_indices: Vec<usize>,
}

impl Reader {
    fn new(input: &str) -> Self {
        Self {
            buf: input.encode_utf16().collect(),
            pos: 0,
            line_number: 0,
            line_start: 0,
            lenient: true,
            peeked: Peeked::None,
            peeked_number_len: 0,
            stack: vec![Scope::EmptyDocument],
            path_names: vec![None],
            path_indices: vec![0],
        }
    }

    fn location_suffix(&self) -> String {
        let line = self.line_number + 1;
        let column = self.pos - self.line_start + 1;
        let path = self.get_path();
        format!(" at line {line} column {column} path {path}")
    }

    fn get_path(&self) -> String {
        let mut out = String::from("$");
        for i in 0..self.stack.len() {
            match self.stack[i] {
                Scope::EmptyArray | Scope::NonEmptyArray => {
                    let _ = write!(out, "[{}]", self.path_indices[i]);
                }
                Scope::EmptyObject | Scope::DanglingName | Scope::NonEmptyObject => {
                    out.push('.');
                    if let Some(name) = &self.path_names[i] {
                        out.push_str(name);
                    }
                }
                Scope::EmptyDocument | Scope::NonEmptyDocument => {}
            }
        }
        out
    }

    fn syntax_error(&self, message: &str) -> GsonParseError {
        let loc = self.location_suffix();
        GsonParseError::Syntax(format!(
            "com.google.gson.stream.MalformedJsonException: {message}{loc}\nSee {TROUBLESHOOTING_URL}"
        ))
    }

    fn eof_error(&self) -> GsonParseError {
        let loc = self.location_suffix();
        GsonParseError::Syntax(format!("java.io.EOFException: End of input{loc}"))
    }

    fn check_lenient(&self) -> Result<(), GsonParseError> {
        if self.lenient {
            Ok(())
        } else {
            Err(self.syntax_error(
                "Use JsonReader.setStrictness(Strictness.LENIENT) to accept malformed JSON",
            ))
        }
    }

    fn push_scope(&mut self, scope: Scope) {
        self.stack.push(scope);
        self.path_names.push(None);
        self.path_indices.push(0);
    }

    fn pop_scope(&mut self) {
        self.stack.pop();
        self.path_names.pop();
        self.path_indices.pop();
        if let Some(idx) = self.path_indices.last_mut() {
            *idx += 1;
        }
    }

    fn is_literal(&self, c: u16) -> Result<bool, GsonParseError> {
        match c {
            // '/', '\\', ';', '#', '=' trigger checkLenient() in Gson.
            0x2F | 0x5C | 0x3B | 0x23 | 0x3D => {
                self.check_lenient()?;
                Ok(false)
            }
            // '{', '}', '[', ']', ':', ',', ' ', '\t', '\f', '\r', '\n'
            0x7B | 0x7D | 0x5B | 0x5D | 0x3A | 0x2C | 0x20 | 0x09 | 0x0C | 0x0D | 0x0A => Ok(false),
            _ => Ok(true),
        }
    }

    fn skip_to_end_of_line(&mut self) {
        while self.pos < self.buf.len() {
            let c = self.buf[self.pos];
            self.pos += 1;
            if c == u16::from(b'\n') {
                self.line_number += 1;
                self.line_start = self.pos;
                break;
            }
            if c == u16::from(b'\r') {
                break;
            }
        }
    }

    fn skip_block_comment(&mut self) -> Result<(), GsonParseError> {
        while self.pos + 1 < self.buf.len() {
            if self.buf[self.pos] == u16::from(b'\n') {
                self.line_number += 1;
                self.line_start = self.pos + 1;
                self.pos += 1;
                continue;
            }
            if self.buf[self.pos] == u16::from(b'*') && self.buf[self.pos + 1] == u16::from(b'/') {
                self.pos += 2;
                return Ok(());
            }
            self.pos += 1;
        }
        Err(self.syntax_error("Unterminated comment"))
    }

    fn next_non_whitespace(&mut self, throw_on_eof: bool) -> Result<Option<u16>, GsonParseError> {
        loop {
            if self.pos >= self.buf.len() {
                if throw_on_eof {
                    return Err(self.eof_error());
                }
                return Ok(None);
            }
            let c = self.buf[self.pos];
            self.pos += 1;
            if c == u16::from(b'\n') {
                self.line_number += 1;
                self.line_start = self.pos;
                continue;
            }
            if c == u16::from(b' ') || c == u16::from(b'\r') || c == u16::from(b'\t') {
                continue;
            }
            if c == u16::from(b'/') {
                if self.pos >= self.buf.len() {
                    return Ok(Some(c));
                }
                self.check_lenient()?;
                let next = self.buf[self.pos];
                if next == u16::from(b'*') {
                    self.pos += 1;
                    self.skip_block_comment()?;
                    continue;
                }
                if next == u16::from(b'/') {
                    self.pos += 1;
                    self.skip_to_end_of_line();
                    continue;
                }
                return Ok(Some(c));
            }
            if c == u16::from(b'#') {
                self.check_lenient()?;
                self.skip_to_end_of_line();
                continue;
            }
            return Ok(Some(c));
        }
    }

    fn consume_non_execute_prefix(&mut self) -> Result<(), GsonParseError> {
        const XSSI: [u16; 5] = [
            b')' as u16,
            b']' as u16,
            b'}' as u16,
            b'\'' as u16,
            b'\n' as u16,
        ];
        // Gson skips leading whitespace/comments, then consumes `)]}'\n` if present.
        let Some(_) = self.next_non_whitespace(false)? else {
            return Ok(());
        };
        self.pos -= 1;
        if self.pos + XSSI.len() <= self.buf.len()
            && self.buf[self.pos..self.pos + XSSI.len()] == XSSI
        {
            self.pos += XSSI.len();
        }
        Ok(())
    }

    fn peek_keyword(&mut self) -> Result<Peeked, GsonParseError> {
        let Some(&first) = self.buf.get(self.pos) else {
            return Ok(Peeked::None);
        };
        let (keyword, upper, peeking): (&[u8], &[u8], Peeked) = match first {
            0x74 | 0x54 => (b"true", b"TRUE", Peeked::True),
            0x66 | 0x46 => (b"false", b"FALSE", Peeked::False),
            0x6E | 0x4E => (b"null", b"NULL", Peeked::Null),
            _ => return Ok(Peeked::None),
        };
        let len = keyword.len();
        if self.pos + len > self.buf.len() {
            return Ok(Peeked::None);
        }
        for i in 1..len {
            let c = self.buf[self.pos + i];
            if c != u16::from(keyword[i]) && c != u16::from(upper[i]) {
                return Ok(Peeked::None);
            }
        }
        if let Some(&after) = self.buf.get(self.pos + len) {
            if self.is_literal(after)? {
                return Ok(Peeked::None);
            }
        }
        self.pos += len;
        self.peeked = peeking;
        Ok(peeking)
    }

    fn peek_number(&mut self) -> Result<Peeked, GsonParseError> {
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum NumState {
            None,
            Sign,
            Zero,
            Digit,
            Decimal,
            FractionDigit,
            ExpE,
            ExpSign,
            ExpDigit,
        }
        let mut state = NumState::None;
        let mut i = 0;
        while let Some(&c) = self.buf.get(self.pos + i) {
            match c {
                0x2D => {
                    // '-'
                    if state == NumState::None {
                        state = NumState::Sign;
                    } else if state == NumState::ExpE {
                        state = NumState::ExpSign;
                    } else {
                        return Ok(Peeked::None);
                    }
                }
                0x2B => {
                    // '+'
                    if state == NumState::ExpE {
                        state = NumState::ExpSign;
                    } else {
                        return Ok(Peeked::None);
                    }
                }
                0x65 | 0x45 => {
                    // 'e' | 'E'
                    if matches!(
                        state,
                        NumState::Zero | NumState::Digit | NumState::FractionDigit
                    ) {
                        state = NumState::ExpE;
                    } else {
                        return Ok(Peeked::None);
                    }
                }
                0x2E => {
                    // '.'
                    if matches!(state, NumState::Zero | NumState::Digit) {
                        state = NumState::Decimal;
                    } else {
                        return Ok(Peeked::None);
                    }
                }
                0x30..=0x39 => match state {
                    NumState::None | NumState::Sign => {
                        state = if c == 0x30 {
                            NumState::Zero
                        } else {
                            NumState::Digit
                        };
                    }
                    NumState::Digit => {}
                    NumState::Zero => return Ok(Peeked::None),
                    NumState::Decimal | NumState::FractionDigit => {
                        state = NumState::FractionDigit;
                    }
                    NumState::ExpE | NumState::ExpSign | NumState::ExpDigit => {
                        state = NumState::ExpDigit;
                    }
                },
                _ => {
                    if !self.is_literal(c)? {
                        break;
                    }
                    return Ok(Peeked::None);
                }
            }
            i += 1;
        }
        if matches!(
            state,
            NumState::Zero | NumState::Digit | NumState::FractionDigit | NumState::ExpDigit
        ) {
            self.peeked_number_len = i;
            self.peeked = Peeked::Number;
            Ok(Peeked::Number)
        } else {
            Ok(Peeked::None)
        }
    }

    fn do_peek(&mut self) -> Result<Peeked, GsonParseError> {
        let scope = *self.stack.last().expect("stack is non-empty");
        match scope {
            Scope::EmptyArray => {
                *self.stack.last_mut().expect("stack") = Scope::NonEmptyArray;
            }
            Scope::NonEmptyArray => {
                let c = self.next_non_whitespace(true)?.expect("throw_on_eof");
                match c {
                    0x5D => {
                        // ']'
                        self.peeked = Peeked::EndArray;
                        return Ok(Peeked::EndArray);
                    }
                    0x3B => {
                        // ';'
                        self.check_lenient()?;
                    }
                    0x2C => {} // ','
                    _ => return Err(self.syntax_error("Unterminated array")),
                }
            }
            Scope::EmptyObject | Scope::NonEmptyObject => {
                return self.peek_object_name(scope);
            }
            Scope::DanglingName => {
                *self.stack.last_mut().expect("stack") = Scope::NonEmptyObject;
                let c = self.next_non_whitespace(true)?.expect("throw_on_eof");
                match c {
                    0x3A => {} // ':'
                    0x3D => {
                        // '=' or '=>'
                        self.check_lenient()?;
                        if self.buf.get(self.pos) == Some(&u16::from(b'>')) {
                            self.pos += 1;
                        }
                    }
                    _ => return Err(self.syntax_error("Expected ':'")),
                }
            }
            Scope::EmptyDocument => {
                if self.lenient {
                    self.consume_non_execute_prefix()?;
                }
                *self.stack.last_mut().expect("stack") = Scope::NonEmptyDocument;
            }
            Scope::NonEmptyDocument => {
                let c = self.next_non_whitespace(false)?;
                if c.is_none() {
                    self.peeked = Peeked::Eof;
                    return Ok(Peeked::Eof);
                }
                self.check_lenient()?;
                self.pos -= 1;
            }
        }

        self.peek_value(scope)
    }

    fn peek_object_name(&mut self, scope: Scope) -> Result<Peeked, GsonParseError> {
        *self.stack.last_mut().expect("stack") = Scope::DanglingName;
        if scope == Scope::NonEmptyObject {
            let c = self.next_non_whitespace(true)?.expect("throw_on_eof");
            match c {
                0x7D => {
                    // '}'
                    self.peeked = Peeked::EndObject;
                    return Ok(Peeked::EndObject);
                }
                0x3B => {
                    // ';'
                    self.check_lenient()?;
                }
                0x2C => {} // ','
                _ => return Err(self.syntax_error("Unterminated object")),
            }
        }
        let c = self.next_non_whitespace(true)?.expect("throw_on_eof");
        let result = match c {
            0x22 => Peeked::DoubleQuotedName, // '"'
            0x27 => {
                // '\''
                self.check_lenient()?;
                Peeked::SingleQuotedName
            }
            0x7D => {
                // '}'
                if scope == Scope::NonEmptyObject {
                    return Err(self.syntax_error("Expected name"));
                }
                Peeked::EndObject
            }
            _ => {
                self.check_lenient()?;
                self.pos -= 1;
                if self.is_literal(c)? {
                    Peeked::UnquotedName
                } else {
                    return Err(self.syntax_error("Expected name"));
                }
            }
        };
        self.peeked = result;
        Ok(result)
    }

    fn peek_value(&mut self, scope: Scope) -> Result<Peeked, GsonParseError> {
        let Some(c) = self.next_non_whitespace(scope != Scope::EmptyDocument)? else {
            self.peeked = Peeked::Eof;
            return Ok(Peeked::Eof);
        };
        match c {
            0x5D => {
                // ']'
                if scope == Scope::EmptyArray {
                    self.peeked = Peeked::EndArray;
                    return Ok(Peeked::EndArray);
                }
                if scope == Scope::NonEmptyArray {
                    self.check_lenient()?;
                    self.pos -= 1;
                    self.peeked = Peeked::Null;
                    return Ok(Peeked::Null);
                }
                return Err(self.syntax_error("Unexpected value"));
            }
            0x3B | 0x2C => {
                // ';' | ','
                if scope == Scope::EmptyArray || scope == Scope::NonEmptyArray {
                    self.check_lenient()?;
                    self.pos -= 1;
                    self.peeked = Peeked::Null;
                    return Ok(Peeked::Null);
                }
                return Err(self.syntax_error("Unexpected value"));
            }
            0x27 => {
                // '\''
                self.check_lenient()?;
                self.peeked = Peeked::SingleQuoted;
                return Ok(Peeked::SingleQuoted);
            }
            0x22 => {
                // '"'
                self.peeked = Peeked::DoubleQuoted;
                return Ok(Peeked::DoubleQuoted);
            }
            0x5B => {
                // '['
                self.peeked = Peeked::BeginArray;
                return Ok(Peeked::BeginArray);
            }
            0x7B => {
                // '{'
                self.peeked = Peeked::BeginObject;
                return Ok(Peeked::BeginObject);
            }
            _ => {
                self.pos -= 1;
            }
        }

        let kw = self.peek_keyword()?;
        if kw != Peeked::None {
            return Ok(kw);
        }
        let num = self.peek_number()?;
        if num != Peeked::None {
            return Ok(num);
        }
        if !self.is_literal(self.buf[self.pos])? {
            return Err(self.syntax_error("Expected value"));
        }
        self.check_lenient()?;
        self.peeked = Peeked::Unquoted;
        Ok(Peeked::Unquoted)
    }

    fn peek(&mut self) -> Result<Peeked, GsonParseError> {
        if self.peeked == Peeked::None {
            self.do_peek()
        } else {
            Ok(self.peeked)
        }
    }

    fn read_escape(&mut self) -> Result<u16, GsonParseError> {
        if self.pos >= self.buf.len() {
            return Err(self.syntax_error("Unterminated escape sequence"));
        }
        let escaped = self.buf[self.pos];
        self.pos += 1;
        match escaped {
            0x75 => {
                // 'u'
                if self.pos + 4 > self.buf.len() {
                    return Err(self.syntax_error("Unterminated escape sequence"));
                }
                let mut result: u16 = 0;
                for offset in 0..4 {
                    let c = self.buf[self.pos + offset];
                    let digit = match c {
                        0x30..=0x39 => c - 0x30,
                        0x61..=0x66 => c - 0x61 + 10,
                        0x41..=0x46 => c - 0x41 + 10,
                        _ => {
                            let hex = String::from_utf16_lossy(&self.buf[self.pos..self.pos + 4]);
                            return Err(
                                self.syntax_error(&format!("Malformed Unicode escape \\u{hex}"))
                            );
                        }
                    };
                    result = (result << 4) | digit;
                }
                self.pos += 4;
                Ok(result)
            }
            0x74 => Ok(u16::from(b'\t')),
            0x62 => Ok(0x08),
            0x6E => Ok(u16::from(b'\n')),
            0x72 => Ok(u16::from(b'\r')),
            0x66 => Ok(0x0C),
            0x0A => {
                self.line_number += 1;
                self.line_start = self.pos;
                Ok(u16::from(b'\n'))
            }
            0x27 | 0x22 | 0x5C | 0x2F => Ok(escaped),
            _ => Err(self.syntax_error("Invalid escape sequence")),
        }
    }

    fn next_quoted_value(&mut self, quote: u16) -> Result<String, GsonParseError> {
        let mut units: Vec<u16> = Vec::new();
        while self.pos < self.buf.len() {
            let c = self.buf[self.pos];
            self.pos += 1;
            if c == quote {
                return Ok(String::from_utf16_lossy(&units));
            }
            if c == u16::from(b'\\') {
                units.push(self.read_escape()?);
            } else {
                if c == u16::from(b'\n') {
                    self.line_number += 1;
                    self.line_start = self.pos;
                }
                units.push(c);
            }
        }
        Err(self.syntax_error("Unterminated string"))
    }

    fn next_unquoted_value(&mut self) -> Result<String, GsonParseError> {
        let start = self.pos;
        while let Some(&c) = self.buf.get(self.pos) {
            if !self.is_literal(c)? {
                break;
            }
            self.pos += 1;
        }
        Ok(String::from_utf16_lossy(&self.buf[start..self.pos]))
    }

    fn next_name(&mut self) -> Result<String, GsonParseError> {
        let p = self.peek()?;
        let name = match p {
            Peeked::UnquotedName => self.next_unquoted_value()?,
            Peeked::SingleQuotedName => self.next_quoted_value(u16::from(b'\''))?,
            Peeked::DoubleQuotedName => self.next_quoted_value(u16::from(b'"'))?,
            _ => return Err(self.syntax_error("Expected name")),
        };
        self.peeked = Peeked::None;
        if let Some(slot) = self.path_names.last_mut() {
            *slot = Some(name.clone());
        }
        Ok(name)
    }

    fn next_primitive(&mut self, p: Peeked) -> Result<GsonValue, GsonParseError> {
        let value = match p {
            Peeked::Null => GsonValue::Null,
            Peeked::True => GsonValue::Bool(true),
            Peeked::False => GsonValue::Bool(false),
            Peeked::SingleQuoted => GsonValue::String(self.next_quoted_value(u16::from(b'\''))?),
            Peeked::DoubleQuoted => GsonValue::String(self.next_quoted_value(u16::from(b'"'))?),
            Peeked::Unquoted => GsonValue::String(self.next_unquoted_value()?),
            Peeked::Number => {
                let raw = String::from_utf16_lossy(
                    &self.buf[self.pos..self.pos + self.peeked_number_len],
                );
                self.pos += self.peeked_number_len;
                GsonValue::Number(raw)
            }
            _ => return Err(self.syntax_error("Expected value")),
        };
        self.peeked = Peeked::None;
        if let Some(idx) = self.path_indices.last_mut() {
            *idx += 1;
        }
        Ok(value)
    }
}

enum Frame {
    Array(Vec<GsonValue>),
    Object {
        entries: Vec<(String, GsonValue)>,
        key: Option<String>,
    },
}

fn insert_object_entry(entries: &mut Vec<(String, GsonValue)>, key: String, value: GsonValue) {
    if let Some((_, existing)) = entries.iter_mut().find(|(k, _)| *k == key) {
        *existing = value;
    } else {
        entries.push((key, value));
    }
}

fn parse_element(input: &str) -> Result<GsonValue, GsonParseError> {
    // Gson's JsonReader skips a single leading UTF-8 BOM before line/column counting starts.
    let stripped = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut reader = Reader::new(stripped);

    let first = reader.peek()?;
    if first == Peeked::Eof {
        return Ok(GsonValue::Null);
    }

    let mut frames: Vec<Frame> = Vec::new();
    let root = loop {
        if let Some(Frame::Object { key, .. }) = frames.last_mut() {
            if key.is_none() {
                let p = reader.peek()?;
                if p == Peeked::EndObject {
                    reader.peeked = Peeked::None;
                    reader.pop_scope();
                    let Some(Frame::Object { entries, .. }) = frames.pop() else {
                        unreachable!()
                    };
                    let val = GsonValue::Object(entries);
                    if let Some(done) = finish_value(&mut frames, val) {
                        break done;
                    }
                    continue;
                }
                let name = reader.next_name()?;
                *key = Some(name);
            }
        }

        let p = reader.peek()?;
        match p {
            Peeked::BeginArray => {
                reader.peeked = Peeked::None;
                reader.push_scope(Scope::EmptyArray);
                frames.push(Frame::Array(Vec::new()));
            }
            Peeked::EndArray => {
                reader.peeked = Peeked::None;
                reader.pop_scope();
                let Some(Frame::Array(items)) = frames.pop() else {
                    unreachable!()
                };
                let val = GsonValue::Array(items);
                if let Some(done) = finish_value(&mut frames, val) {
                    break done;
                }
            }
            Peeked::BeginObject => {
                reader.peeked = Peeked::None;
                reader.push_scope(Scope::EmptyObject);
                frames.push(Frame::Object {
                    entries: Vec::new(),
                    key: None,
                });
            }
            _ => {
                let val = reader.next_primitive(p)?;
                if let Some(done) = finish_value(&mut frames, val) {
                    break done;
                }
            }
        }
    };

    // Match `JsonParser.parseReader`: restore non-lenient strictness before checking EOF,
    // skipping the trailing check when the parsed element is `JsonNull` (Gson 2.11.0).
    if !matches!(root, GsonValue::Null) {
        reader.lenient = false;
        if reader.peek()? != Peeked::Eof {
            return Err(reader.syntax_error(
                "Use JsonReader.setStrictness(Strictness.LENIENT) to accept malformed JSON",
            ));
        }
    }

    Ok(root)
}

fn finish_value(frames: &mut [Frame], value: GsonValue) -> Option<GsonValue> {
    match frames.last_mut() {
        None => Some(value),
        Some(Frame::Array(items)) => {
            items.push(value);
            None
        }
        Some(Frame::Object { entries, key }) => {
            let k = key.take().expect("object key set before value");
            insert_object_entry(entries, k, value);
            None
        }
    }
}

/// Parses `input` as Gson 2.11.0 `JsonParser.parseString(input).getAsJsonObject()`.
///
/// Returns the object entries in insertion order converted to [`ClaimValue`], or a
/// [`GsonParseError`] whose message matches Gson 2.11.0.
pub fn parse_json_object(input: &str) -> Result<Vec<(String, ClaimValue)>, GsonParseError> {
    let mut element = parse_element(input)?;
    match &mut element {
        GsonValue::Object(entries) => Ok(std::mem::take(entries)
            .into_iter()
            .map(|(k, v)| (k, v.into_claim_value()))
            .collect()),
        other => {
            let mut rendered = String::from("Not a JSON Object: ");
            other.write_gson_json(&mut rendered);
            Err(GsonParseError::NotAnObject(rendered))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_lenient_objects_and_values() {
        for input in [
            "{x:1}",
            "{'a':1}",
            r#"{"a":yes}"#,
            r#"{"a":1.2.3}"#,
            r#"{"a"=11}"#,
            r#"{"a"=>12}"#,
            r#"{"a":1;"b":2}"#,
            r#"/*c*/{"a":13}"#,
            "{\"a\":15 #c\n}",
            ")]}'\n{\"a\":16}",
            r#"{"a":[1,]}"#,
            r#"{"a":[,]}"#,
            r#"{"a":NaN}"#,
            r#"{"a":1e400}"#,
            "{\"a\":\"x\ny\"}",
            "{a:1,a:2}",
            "\u{feff}{\"a\":1}",
        ] {
            assert!(
                parse_json_object(input).is_ok(),
                "expected ok for {input:?}"
            );
        }
    }

    #[test]
    fn non_ascii_whitespace_and_neg_zero_match_gson() {
        assert_eq!(
            parse_json_object("\u{3000}").unwrap_err(),
            GsonParseError::NotAnObject("Not a JSON Object: \"\u{3000}\"".to_owned())
        );
        assert_eq!(
            parse_json_object("\u{00a0}").unwrap_err(),
            GsonParseError::NotAnObject("Not a JSON Object: \"\u{00a0}\"".to_owned())
        );
        assert_eq!(
            parse_json_object("-0").unwrap_err(),
            GsonParseError::NotAnObject("Not a JSON Object: -0".to_owned())
        );
        assert_eq!(
            parse_json_object("").unwrap_err(),
            GsonParseError::NotAnObject("Not a JSON Object: null".to_owned())
        );
        assert_eq!(
            parse_json_object("\u{feff}").unwrap_err(),
            GsonParseError::NotAnObject("Not a JSON Object: null".to_owned())
        );
    }

    #[test]
    fn deeply_nested_array_does_not_overflow_stack() {
        let nested = format!("{}{}", "[".repeat(300), "]".repeat(300));
        assert!(matches!(
            parse_json_object(&nested),
            Err(GsonParseError::NotAnObject(_))
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn differential_corpus_against_optional_gson_jar() {
        let mut inputs: Vec<String> = vec![
            "",
            " ",
            "\t\r\n",
            "\u{feff}",
            "\u{feff}{\"a\":1}",
            "\u{feff}\u{feff}{\"a\":1}",
            "\u{3000}",
            "\u{00a0}",
            "\x0b",
            "\x0c",
            "-0",
            "0",
            "01",
            "-01",
            "1.",
            ".5",
            "+1",
            "1e400",
            "-1e400",
            "1e2e3",
            "1.2.3",
            "NaN",
            "Infinity",
            "-Infinity",
            "true",
            "false",
            "null",
            "null foo",
            "null //c",
            "NULL bar",
            "TRUE",
            "False",
            "nULL",
            "trueX",
            "nullx",
            "1x",
            "-",
            "{}",
            "[]",
            "{",
            "}",
            "[",
            "]",
            "{,}",
            "{a:1}",
            "{a:1,}",
            "{a:1,,b:2}",
            "{a:1;b:2}",
            "{a=1}",
            "{a=>1}",
            "{'a':1}",
            "{a b:1}",
            "{\"a\":}",
            "{\"a\":,\"b\":1}",
            "{\"a\":yes no}",
            "{\"a\":\"x\ny\"}",
            "{\"a\":\"\\'\"}",
            "{\"a\":\"\\q\"}",
            "{\"a\":\"\\u123g\"}",
            "{\"a\":\"\\u0041\"}",
            "{\"a\":\"\\uD83D\\uDE00\"}",
            "/*c*/{\"a\":1}",
            "/*unterminated",
            "{\"a\":1}//c",
            "{\"a\":1}/*c*/",
            "{\"a\":1 #c\n}",
            ")]}'\n{\"a\":1}",
            ")]}'{\"a\":1}",
            "{\"a\":[1,]}",
            "{\"a\":[,]}",
            "{\"a\":[1;2]}",
            "{\"a\":[1,,2]}",
            "{\"a\":[1,2,",
            "{\"a\":{\"b\":",
            "{\"a\":1}   ",
            "{\"a\":1} x",
            "\"unterminated",
            "\"abc\\",
            "'single'",
            "foo\x01bar",
            "{not \0json",
            "{\"a\":\"\\n\\r\\t\\b\\f\\\\\\\"\\/\"}",
            "{\"a\":\"\\\n\"}",
            ":foo",
            ";foo",
            ",foo",
            "=foo",
            "#comment\n{\"a\":1}",
            "//comment\n{\"a\":1}",
            "{\"😀\":1, \"b\" 2}",
            "{a:1,a:2}",
            "{\"a\":[1,2,3]}",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();

        // Deterministic PRNG mutations over base tokens (200 cases).
        let bases = [
            "{\"a\":1,\"b\":\"x\"}",
            "{k:v,m:[1,2]}",
            "/*c*/{'a'=>[1;2]}",
            "{\"s\":\"\\u0041\\n\"}",
            ")]}'\n{\"x\":true}",
        ];
        let mut seed: u64 = 0x5EED_2026_1217;
        let mut next_u64 = || {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            seed
        };
        let patches = [
            "", "{", "}", "[", "]", ":", ",", ";", "=", "=>", "\"", "'", "\\", "\n", "\r\n", " ",
            "/", "//", "/*", "*/", "#", "0", "-", ".", "a", "あ", "\x01",
        ];
        for _ in 0..200 {
            let pick = |r: u64, len: usize| {
                usize::try_from(r % u64::try_from(len).expect("len fits in u64"))
                    .expect("remainder fits in usize")
            };
            let base = bases[pick(next_u64(), bases.len())];
            let chars: Vec<char> = base.chars().collect();
            let pos = pick(next_u64(), chars.len() + 1);
            let patch = patches[pick(next_u64(), patches.len())];
            let mut mutated: String = chars[..pos].iter().collect();
            mutated.push_str(patch);
            if pos < chars.len() && (next_u64() & 1) == 0 {
                mutated.extend(&chars[pos + 1..]);
            } else {
                mutated.extend(&chars[pos..]);
            }
            inputs.push(mutated);
        }

        let jar = std::env::var("GSON_JAR").ok();
        let own_gson = std::env::var("OWN_GSON_JAVA").ok();
        if let (Some(jar), Some(own_gson)) = (jar, own_gson) {
            use std::io::Write as _;
            use std::process::{Command, Stdio};
            let mut child = Command::new("java")
                .args(["-cp", &jar, &own_gson])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .expect("spawn java OwnGson");
            {
                let mut stdin = child.stdin.take().unwrap();
                for inp in &inputs {
                    for b in inp.as_bytes() {
                        write!(stdin, "{b:02x}").unwrap();
                    }
                    writeln!(stdin).unwrap();
                }
            }
            let output = child.wait_with_output().expect("wait java");
            assert!(
                output.status.success(),
                "java failed: {:?}",
                String::from_utf8_lossy(&output.stderr)
            );
            let stdout = String::from_utf8(output.stdout).unwrap();
            let lines: Vec<&str> = stdout.lines().collect();
            assert_eq!(lines.len(), inputs.len());
            let mut diffs = Vec::new();
            for (inp, line) in inputs.iter().zip(lines) {
                let actual = parse_json_object(inp);
                // Extract Gson's `error` and `message` fields using our own parser!
                let expected_entries =
                    parse_json_object(line).expect("OwnGson output is JSON object");
                let err_kind = expected_entries
                    .iter()
                    .find(|(k, _)| k == "error")
                    .and_then(|(_, v)| match v {
                        ClaimValue::String(s) => Some(s.as_str()),
                        _ => None,
                    });
                let err_msg = expected_entries
                    .iter()
                    .find(|(k, _)| k == "message")
                    .and_then(|(_, v)| match v {
                        ClaimValue::String(s) => Some(s.as_str()),
                        _ => None,
                    });
                match (actual, err_kind, err_msg) {
                    (Ok(_), None, _) => {}
                    (Err(e), Some(_), Some(want)) if e.message() == want => {}
                    (got, kind, want) => {
                        diffs.push(format!(
                            "input={inp:?}\n  got ={got:?}\n  want=({kind:?}, {want:?})"
                        ));
                    }
                }
            }
            assert!(
                diffs.is_empty(),
                "{} diffs against Gson 2.11.0:\n{}",
                diffs.len(),
                diffs
                    .iter()
                    .take(15)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("\n")
            );
        } else {
            for inp in &inputs {
                let _ = parse_json_object(inp);
            }
        }
    }
}
