//! A JSON parser for request bodies.
//!
//! It reads numbers exactly (an integer that fits an i64 stays an integer; any other number is
//! the correctly rounded double of its text) and records where every object key starts, so
//! a refused key can be reported by line and column as the official emulator reports it.

#[cfg(test)]
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};

#[cfg(test)]
thread_local! {
    static UNION_CALLS: Cell<usize> = const { Cell::new(0) };
    static HAS_NON_DOT_KEY_CHECKS: Cell<usize> = const { Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn union_calls() -> usize {
    UNION_CALLS.with(Cell::get)
}

use fireemu_core_database::node::{Assembly, Built, VALUE_KEY};
use fireemu_core_database::path::PRIORITY_KEY;
use fireemu_core_database::server_value::{is_placeholder, SERVER_VALUE_KEY};
use fireemu_core_database::{Json, Leaf, Limits, Node, Number};

/// A body that is not one JSON value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError;

/// An object key and where it starts: the 1-based line and column of its opening quote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyAt {
    /// The decoded key.
    pub key: String,
    /// The line.
    pub line: usize,
    /// The column, in characters.
    pub column: usize,
    /// How many objects and arrays enclose the key's object (0 for the outermost).
    pub depth: usize,
}

/// How the members of an object are put together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Members {
    /// A repeated key keeps its last value.
    Last,
    /// As the official emulator's REST parser reads them, one after another, from `from_depth`
    /// down (see [`OfficialObject`]); objects above that depth keep the last value.
    Official { from_depth: usize },
    /// Every value a key was given, merged: what the official emulator measures for its
    /// path-length limit, which counts a member that a later one replaces.
    Union,
}

/// A body read with the last value of a repeated key, as [`parse_with_keys_replacing`] reads it.
#[derive(Debug)]
pub struct NotedBody {
    /// The value.
    pub json: Json,
    /// The keys of the body in the order they were sent, when asked for.
    pub keys: Vec<KeyAt>,
    /// Whether a lone surrogate escape was replaced.
    pub replaced: bool,
    /// Whether an object repeats a key, holds `.value` or `.sv` beside another member, or
    /// holds a null `.value`: the bodies [`parse_official_members`] can read differently.
    pub irregular: bool,
    /// Whether an object repeats a key or holds `.value` or `.sv` beside another member: the
    /// irregular bodies production was recorded reading as the official emulator does
    /// (RTDB-PRIORITY-20261207-01). A null `.value` alone is not among them.
    pub mixed: bool,
}

/// [`parse`] (or [`parse_replacing`] with a replacement; [`parse_with_keys_replacing`] when
/// `record_keys`) that also reports whether the body is one the official emulator's
/// member-by-member reading can differ on.
pub fn parse_noting_irregular(
    text: &str,
    with: Option<char>,
    record_keys: bool,
) -> Result<NotedBody, ParseError> {
    let mut parser = Parser::new(text, record_keys);
    if let Some(with) = with {
        parser.lone = Lone::Replace(with);
    }
    let json = parser.whole()?;
    Ok(NotedBody {
        json,
        keys: parser.keys,
        replaced: parser.replaced,
        irregular: parser.irregular,
        mixed: parser.mixed,
    })
}

/// Reads a body as the official emulator's REST parser does (firebase-database-emulator
/// v4.11.2, measured on every order of up to three members; see `OfficialObject`), for the
/// objects at `from_depth` and below. A body it refuses is a [`ParseError`].
pub fn parse_official_members(
    text: &str,
    with: char,
    from_depth: usize,
) -> Result<Json, ParseError> {
    let mut parser = Parser::new(text, false);
    parser.lone = Lone::Replace(with);
    parser.members = Members::Official { from_depth };
    parser.whole()
}

/// Reads a body keeping every value a repeated key was given: objects merged member by member,
/// arrays item by item, and an object or an array kept over a leaf. The official emulator
/// measures the path-length limit while it reads, so a member a later one replaces still counts.
pub fn parse_member_union(text: &str, with: char) -> Result<Json, ParseError> {
    #[cfg(test)]
    UNION_CALLS.with(|c| c.set(c.get() + 1));
    let mut parser = Parser::new(text, false);
    parser.lone = Lone::Replace(with);
    parser.members = Members::Union;
    parser.whole()
}

/// One object as the official emulator's REST parser builds it, member by member in the order
/// sent (measured on v4.11.2 for every sequence of up to three members drawn from a null child,
/// an empty child, a child, `.value`, `.value` null, `.sv` and `.priority`, by PUT, POST and
/// PATCH, at the top and nested):
/// - `.priority` keeps its last value;
/// - `.value` and `.sv` make the object a leaf, the later of them winning. `.value` is refused
///   after a child that writes something, and when it is null, an object or an array; `.sv` is
///   accepted after children, which are then dropped, and refused when it names no server
///   value (`"timestamp"` or `{"increment": <number>}`), whatever follows it;
/// - a child is refused once the object is a leaf. One that writes nothing (a null, or an
///   object or array of nothing but such values) changes nothing, so it does not replace an
///   earlier child of the same key; any other replaces it.
#[derive(Default)]
struct OfficialObject {
    children: BTreeMap<String, Json>,
    /// Whether a child that writes something was read.
    written: bool,
    leaf: Option<(&'static str, Json)>,
    priority: Option<Json>,
}

impl OfficialObject {
    fn add(&mut self, key: String, value: Json) -> Result<(), ParseError> {
        match key.as_str() {
            // A `.priority` that cannot be a priority is refused as it is read, even where a
            // later `.priority` would replace it (measured: `{".priority":true,".priority":7}`).
            PRIORITY_KEY if !may_be_priority(&value) => return Err(ParseError),
            PRIORITY_KEY => self.priority = Some(value),
            VALUE_KEY => {
                if self.written || matches!(value, Json::Null | Json::Object(_) | Json::Array(_)) {
                    return Err(ParseError);
                }
                self.leaf = Some((VALUE_KEY, value));
            }
            // A `.sv` that names no server value is refused as it is read, even where a later
            // member would replace it (measured: `{".sv":"bogus",".value":7}`).
            SERVER_VALUE_KEY if !is_placeholder(&value) => return Err(ParseError),
            SERVER_VALUE_KEY => self.leaf = Some((SERVER_VALUE_KEY, value)),
            _ if self.leaf.is_some() => return Err(ParseError),
            _ if writes_nothing(&value) => {
                self.children.entry(key).or_insert(value);
            }
            _ => {
                self.children.insert(key, value);
                self.written = true;
            }
        }
        Ok(())
    }

    fn finish(self) -> Json {
        let mut map = match self.leaf {
            Some((key, value)) => BTreeMap::from([(key.to_owned(), value)]),
            None => self.children,
        };
        if let Some(priority) = self.priority {
            map.insert(PRIORITY_KEY.to_owned(), priority);
        }
        Json::Object(map)
    }
}

/// Whether the official emulator's reader takes `value` as a `.priority` member: a null, a
/// number, a string or a server value (measured: `true`, an array and `{"x":1}` are refused).
fn may_be_priority(value: &Json) -> bool {
    match value {
        Json::Null | Json::Number(_) | Json::String(_) => true,
        Json::Object(map) => map.contains_key(SERVER_VALUE_KEY),
        _ => false,
    }
}

/// Whether a value stores nothing: a null, or an object or array of nothing but such values
/// (a null `.priority` among them). `.value`, `.sv` and a `.priority` that is not null hold
/// something (a null `.value` is refused where its object is read), so an object with one
/// is left to the node builder.
fn writes_nothing(json: &Json) -> bool {
    match json {
        Json::Null => true,
        Json::Object(map) => map.values().all(writes_nothing),
        Json::Array(items) => items.iter().all(writes_nothing),
        _ => false,
    }
}

/// An array as the object of its indexes.
fn indexed(items: Vec<Json>) -> Json {
    Json::Object(
        items
            .into_iter()
            .enumerate()
            .map(|(index, item)| (index.to_string(), item))
            .collect(),
    )
}

/// Whether `map` holds at least one key that does not begin with `.`.
///
/// Since `BTreeMap` orders keys lexicographically by UTF-8 bytes and all `.`-prefixed strings
/// form one contiguous range (`"." <= key < "/"`), every key begins with `.` if and only if
/// both the first and last keys do.
fn has_non_dot_key(map: &BTreeMap<String, Json>) -> bool {
    match (map.keys().next(), map.keys().next_back()) {
        (Some(first), Some(last)) => {
            #[cfg(test)]
            HAS_NON_DOT_KEY_CHECKS.with(|c| c.set(c.get() + 2));
            !first.starts_with('.') || !last.starts_with('.')
        }
        _ => false,
    }
}

/// Both values a key was given, for [`Members::Union`].
fn union(earlier: Json, later: Json) -> Json {
    match (earlier, later) {
        (Json::Object(mut earlier), Json::Object(later)) => {
            for (key, member) in later {
                union_into(&mut earlier, key, member);
            }
            // A leaf beside children (one value of the key was `.value` or `.sv`, another had
            // children) would hide the children from the limit: the children are measured.
            if has_non_dot_key(&earlier) {
                earlier.remove(VALUE_KEY);
                earlier.remove(SERVER_VALUE_KEY);
            }
            Json::Object(earlier)
        }
        (Json::Array(mut earlier), Json::Array(later)) => {
            for (index, item) in later.into_iter().enumerate() {
                if index < earlier.len() {
                    let merged = union(std::mem::replace(&mut earlier[index], Json::Null), item);
                    earlier[index] = merged;
                } else {
                    earlier.push(item);
                }
            }
            Json::Array(earlier)
        }
        // An object and an array: both are measured, the array as the object of its indexes
        // (the two measure alike while the array has fewer than ten items).
        (Json::Array(items), later @ Json::Object(_)) => union(indexed(items), later),
        (earlier @ Json::Object(_), Json::Array(items)) => union(earlier, indexed(items)),
        (kept @ (Json::Object(_) | Json::Array(_)), _) => kept,
        (_, later) => later,
    }
}

fn union_into(map: &mut BTreeMap<String, Json>, key: String, value: Json) {
    match map.remove(&key) {
        Some(earlier) => map.insert(key, union(earlier, value)),
        None => map.insert(key, value),
    };
}

/// The deepest nesting read; deeper bodies are refused rather than exhausting the stack.
const MAX_NESTING: usize = 512;

/// Parses one JSON value and lists its object keys in document order.
pub fn parse_with_keys(text: &str) -> Result<(Json, Vec<KeyAt>), ParseError> {
    let mut parser = Parser::new(text, true);
    let value = parser.whole()?;
    Ok((value, parser.keys))
}

/// [`parse_with_keys`] for the claims of a token, which also says whether the object's `iat` (the
/// last one of a repeated key) is a number as the official emulator reads one: a number literal that
/// is not an integer beyond the i64 range. The value alone cannot tell, because this parser reads
/// such an integer as a double (a number) and `1e400` as the string "Infinity" (not a number),
/// while the official emulator refuses the first as an `iat` and takes the second for one.
pub fn parse_claims(text: &str) -> Result<(Json, bool), ParseError> {
    let mut parser = Parser::new(text, true);
    let value = parser.whole()?;
    Ok((value, parser.iat_is_number))
}

/// How a lone surrogate escape (`"\ud83d"` without its pair) in a string is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lone {
    /// The text is refused.
    Refuse,
    /// In a string value, the character given (the official emulator stores `?`); a key is still refused.
    Replace(char),
    /// In any string, key or value, the character given (a copy of text made only to be checked).
    ReplaceAll(char),
    /// A WebSocket frame: `?` in a value, as the official emulator stores it, and [`INVALID`] in a key and in the
    /// path of the message (`d.b.p`). No key or path may hold that character (it is a control character, which
    /// every key and path check refuses), so a path or a key that held a lone surrogate never reads as any valid
    /// one, `.priority` included. A lone surrogate in the `authvar` of the message (`d.b.authvar`) is refused as the
    /// whole message was before this reading existed.
    Frame,
}

/// What a lone surrogate in a key or in the path of a frame is read as: a control character, which no key and no
/// path may hold, and which has no meaning of its own (the dot of `.priority` has one).
pub const INVALID: char = '\u{0}';

/// One step of the location of the value being read: an object member, or an array item.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Step {
    Key(String),
    Index,
}

/// [`parse_with_keys`] for a body the emulator profile accepts as the official emulator does: a lone
/// surrogate escape in a string value (`"a\ud83d"`) is `with`, one for each lone unit, and the last
/// answer says whether any was. A key holding one is still refused.
pub fn parse_with_keys_replacing(
    text: &str,
    with: char,
) -> Result<(Json, Vec<KeyAt>, bool), ParseError> {
    let mut parser = Parser::new(text, true);
    parser.lone = Lone::Replace(with);
    let value = parser.whole()?;
    Ok((value, parser.keys, parser.replaced))
}

/// [`parse_with_keys_replacing`] for a WebSocket frame (see [`Lone::Frame`]).
pub fn parse_frame_with_keys(text: &str) -> Result<(Json, Vec<KeyAt>, bool), ParseError> {
    let mut parser = Parser::new(text, true);
    parser.lone = Lone::Frame;
    parser.track(3);
    let value = parser.whole()?;
    Ok((value, parser.keys, parser.replaced))
}

/// [`parse`] with a lone surrogate in a string value read as `with`, as [`parse_with_keys_replacing`] does.
pub fn parse_replacing(text: &str, with: char) -> Result<(Json, bool), ParseError> {
    let mut parser = Parser::new(text, false);
    parser.lone = Lone::Replace(with);
    let value = parser.whole()?;
    Ok((value, parser.replaced))
}

/// [`parse_replacing`] that reads a lone surrogate in a key as `with` too.
pub fn parse_replacing_all(text: &str, with: char) -> Result<(Json, bool), ParseError> {
    let mut parser = Parser::new(text, false);
    parser.lone = Lone::ReplaceAll(with);
    let value = parser.whole()?;
    Ok((value, parser.replaced))
}

/// [`parse_replacing`] for a WebSocket frame (see [`Lone::Frame`]).
pub fn parse_frame(text: &str) -> Result<(Json, bool), ParseError> {
    let mut parser = Parser::new(text, false);
    parser.lone = Lone::Frame;
    parser.track(3);
    let value = parser.whole()?;
    Ok((value, parser.replaced))
}

/// [`parse_prefix`] with a lone surrogate in a string value read as `with`.
pub fn parse_prefix_replacing(text: &str, with: char) -> Result<(Json, usize), ParseError> {
    let mut parser = Parser::new(text, false);
    parser.lone = Lone::Replace(with);
    parser.skip_whitespace();
    let value = parser.value(0)?;
    Ok((value, parser.at))
}

/// What [`parse_node`] made of a file.
#[derive(Debug, PartialEq)]
pub enum Read {
    /// The tree the file describes (none for a file that describes nothing).
    Tree(Option<Node>),
    /// A file to read the long way: with server values, or one the tree may refuse. Nothing is said of
    /// whether it parses.
    Declined,
}

/// Reads a file straight into the tree [`Node::from_json_owned`] builds from the parsed value (against
/// `limits`, at the root), so no parsed value is held next to the tree. A lone surrogate escape in a string
/// value is read as `lone_surrogate` where given and refuses the file otherwise (a key that holds one is
/// refused either way), as [`parse_replacing`] and [`parse`] read it.
///
/// A file that does not parse is an error, unless the file is declined first: the reading stops at the first
/// member it would not build the same way, and the caller reads the file again as a value.
pub fn parse_node(
    text: &str,
    limits: &Limits,
    lone_surrogate: Option<char>,
) -> Result<Read, ParseError> {
    let mut parser = Parser::new(text, false);
    if let Some(with) = lone_surrogate {
        parser.lone = Lone::Replace(with);
    }
    parser.skip_whitespace();
    let built = match parser.node(0, 0, limits) {
        Ok(built) => built,
        Err(Halt::Declined) => return Ok(Read::Declined),
        Err(Halt::Syntax) => return Err(ParseError),
    };
    parser.skip_whitespace();
    if parser.at != text.len() {
        return Err(ParseError);
    }
    Ok(Read::Tree(built.into_node()))
}

/// Why [`Parser::node`] stopped.
enum Halt {
    /// The text is not JSON.
    Syntax,
    /// The tree may not be built from what was read so far.
    Declined,
}

impl From<ParseError> for Halt {
    fn from(_: ParseError) -> Self {
        Self::Syntax
    }
}

/// Parses one JSON value without recording key positions (the common path).
pub fn parse(text: &str) -> Result<Json, ParseError> {
    Parser::new(text, false).whole()
}

/// Parses the JSON value at the start of `text` (after whitespace) and returns it with the
/// byte index just after it.
pub fn parse_prefix(text: &str) -> Result<(Json, usize), ParseError> {
    let mut parser = Parser::new(text, false);
    parser.skip_whitespace();
    let value = parser.value(0)?;
    Ok((value, parser.at))
}

// Independent switches and observations of one read, not states of one machine.
#[allow(clippy::struct_excessive_bools)]
struct Parser<'a> {
    text: &'a str,
    at: usize,
    /// Whether to record where each key starts.
    record_keys: bool,
    /// How a lone surrogate escape is read.
    lone: Lone,
    /// Whether one was.
    replaced: bool,
    /// The location of the value being read, as far as `track` keeps it, and the levels deeper than that.
    path: Vec<Step>,
    skipped: usize,
    limit: usize,
    keys: Vec<KeyAt>,
    /// What the last number read can be as an `iat` (see [`parse_claims`]); `None` before one is read.
    last_number_is_iat: Option<bool>,
    /// Whether the outermost object's last `iat` member is a number the official emulator reads as one.
    iat_is_number: bool,
    /// The last position computed: byte index, line and column. Positions are asked for in
    /// increasing order, so each is computed from the previous one in linear total time.
    mark: (usize, usize, usize),
    /// How repeated and `.`-members are put together.
    members: Members,
    /// See [`NotedBody::irregular`].
    irregular: bool,
    /// See [`NotedBody::mixed`].
    mixed: bool,
}

impl<'a> Parser<'a> {
    fn new(text: &'a str, record_keys: bool) -> Self {
        Self {
            text,
            at: 0,
            record_keys,
            lone: Lone::Refuse,
            replaced: false,
            path: Vec::new(),
            skipped: 0,
            limit: 0,
            keys: Vec::new(),
            last_number_is_iat: None,
            iat_is_number: false,
            mark: (0, 1, 1),
            members: Members::Last,
            irregular: false,
            mixed: false,
        }
    }

    /// Keeps the location of values down to `limit` levels.
    fn track(&mut self, limit: usize) {
        self.limit = limit;
    }

    fn enter(&mut self, step: impl FnOnce() -> Step) {
        if self.skipped > 0 || self.path.len() >= self.limit {
            self.skipped += 1;
        } else {
            self.path.push(step());
        }
    }

    fn leave(&mut self) {
        if self.skipped > 0 {
            self.skipped -= 1;
        } else {
            self.path.pop();
        }
    }

    /// Whether the value being read is the path of a frame (`d.b.p`).
    fn at_frame_path(&self) -> bool {
        self.skipped == 0
            && matches!(
                self.path.as_slice(),
                [Step::Key(d), Step::Key(b), Step::Key(p)] if d == "d" && b == "b" && p == "p"
            )
    }

    /// Whether the value or key being read is inside `d.b.authvar` of a frame.
    fn in_authvar(&self) -> bool {
        matches!(
            self.path.as_slice(),
            [Step::Key(d), Step::Key(b), Step::Key(a)] if d == "d" && b == "b" && a == "authvar"
        )
    }

    fn whole(&mut self) -> Result<Json, ParseError> {
        self.skip_whitespace();
        let value = self.value(0)?;
        self.skip_whitespace();
        if self.at != self.text.len() {
            return Err(ParseError);
        }
        Ok(value)
    }

    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    fn skip_whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn expect(&mut self, literal: &str) -> Result<(), ParseError> {
        if self.text[self.at..].starts_with(literal) {
            self.at += literal.len();
            Ok(())
        } else {
            Err(ParseError)
        }
    }

    fn value(&mut self, depth: usize) -> Result<Json, ParseError> {
        if depth > MAX_NESTING {
            return Err(ParseError);
        }
        match self.peek().ok_or(ParseError)? {
            b'n' => self.expect("null").map(|()| Json::Null),
            b't' => self.expect("true").map(|()| Json::Bool(true)),
            b'f' => self.expect("false").map(|()| Json::Bool(false)),
            b'"' => self.string(false).map(Json::String),
            b'[' => self.array(depth),
            b'{' => self.object(depth),
            b'-' | b'0'..=b'9' => self.number(),
            _ => Err(ParseError),
        }
    }

    fn array(&mut self, depth: usize) -> Result<Json, ParseError> {
        self.at += 1;
        let mut items = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(b']') {
            self.at += 1;
            return Ok(Json::Array(items));
        }
        loop {
            self.skip_whitespace();
            self.enter(|| Step::Index);
            let item = self.value(depth + 1);
            self.leave();
            items.push(item?);
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b']') => {
                    self.at += 1;
                    return Ok(Json::Array(items));
                }
                _ => return Err(ParseError),
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<Json, ParseError> {
        self.at += 1;
        let mut map = BTreeMap::new();
        self.skip_whitespace();
        if self.peek() == Some(b'}') {
            self.at += 1;
            return Ok(Json::Object(map));
        }
        let mut official = match self.members {
            Members::Official { from_depth } if depth >= from_depth => {
                Some(OfficialObject::default())
            }
            _ => None,
        };
        loop {
            self.skip_whitespace();
            if self.peek() != Some(b'"') {
                return Err(ParseError);
            }
            let position = self.record_keys.then(|| self.position());
            let key = self.string(true)?;
            if let Some((line, column)) = position {
                self.keys.push(KeyAt {
                    key: key.clone(),
                    line,
                    column,
                    depth,
                });
            }
            self.skip_whitespace();
            self.expect(":")?;
            self.skip_whitespace();
            let is_iat = depth == 0 && key == "iat";
            if is_iat {
                self.last_number_is_iat = None;
            }
            self.enter(|| Step::Key(key.clone()));
            let value = self.value(depth + 1);
            self.leave();
            let value = value?;
            if is_iat {
                self.iat_is_number = matches!(value, Json::Number(_) | Json::String(_))
                    && self.last_number_is_iat == Some(true);
            }
            if let Some(official) = &mut official {
                official.add(key, value)?;
            } else if self.members == Members::Union {
                union_into(&mut map, key, value);
            } else if map.insert(key, value).is_some() {
                // A repeated key keeps its last value.
                self.irregular = true;
                self.mixed = true;
            }
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b'}') => {
                    self.at += 1;
                    if let Some(official) = official {
                        return Ok(official.finish());
                    }
                    let leaf_members = usize::from(map.contains_key(VALUE_KEY))
                        + usize::from(map.contains_key(SERVER_VALUE_KEY));
                    let others = map.len() - usize::from(map.contains_key(PRIORITY_KEY));
                    if leaf_members > 0 && others > 1 {
                        self.irregular = true;
                        self.mixed = true;
                    } else if map.get(VALUE_KEY) == Some(&Json::Null) {
                        self.irregular = true;
                    }
                    return Ok(Json::Object(map));
                }
                _ => return Err(ParseError),
            }
        }
    }

    /// [`Parser::value`] building the node of the value at `depth` keys below the root, whose path is
    /// `bytes` bytes long, as [`Node::from_json_owned`] would. The syntax it accepts is `value`'s.
    fn node(&mut self, depth: usize, bytes: usize, limits: &Limits) -> Result<Built, Halt> {
        // The tree holds even a `null` to the depth limit.
        if depth > limits.max_depth {
            return Err(Halt::Declined);
        }
        match self.peek().ok_or(Halt::Syntax)? {
            b'n' => self
                .expect("null")
                .map(|()| Built::null())
                .map_err(Halt::from),
            b't' => self
                .expect("true")
                .map_err(Halt::from)
                .and_then(|()| leaf(Leaf::Bool(true), limits)),
            b'f' => self
                .expect("false")
                .map_err(Halt::from)
                .and_then(|()| leaf(Leaf::Bool(false), limits)),
            b'"' => {
                let text = self.string(false)?;
                leaf(Leaf::String(text), limits)
            }
            b'[' => self.node_array(depth, bytes, limits),
            b'{' => self.node_object(depth, bytes, limits),
            b'-' | b'0'..=b'9' => match self.number()? {
                Json::Number(number) => leaf(Leaf::Number(number), limits),
                Json::String(text) => leaf(Leaf::String(text), limits),
                _ => Err(Halt::Syntax),
            },
            _ => Err(Halt::Syntax),
        }
    }

    fn node_array(&mut self, depth: usize, bytes: usize, limits: &Limits) -> Result<Built, Halt> {
        self.at += 1;
        let mut items = Assembly::array(depth, bytes);
        self.skip_whitespace();
        if self.peek() == Some(b']') {
            self.at += 1;
            return items.finish().ok_or(Halt::Declined);
        }
        loop {
            self.skip_whitespace();
            let (item_depth, item_bytes) = items.item(limits).ok_or(Halt::Declined)?;
            let item = self.node(item_depth, item_bytes, limits)?;
            items.push(item);
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b']') => {
                    self.at += 1;
                    return items.finish().ok_or(Halt::Declined);
                }
                _ => return Err(Halt::Syntax),
            }
        }
    }

    fn node_object(&mut self, depth: usize, bytes: usize, limits: &Limits) -> Result<Built, Halt> {
        self.at += 1;
        let mut members = Assembly::object(depth, bytes);
        let mut empty_keys = BTreeSet::new();
        self.skip_whitespace();
        if self.peek() == Some(b'}') {
            self.at += 1;
            return members.finish().ok_or(Halt::Declined);
        }
        loop {
            self.skip_whitespace();
            if self.peek() != Some(b'"') {
                return Err(Halt::Syntax);
            }
            let key = self.string(true)?;
            self.skip_whitespace();
            self.expect(":")?;
            self.skip_whitespace();
            let (member_depth, member_bytes) =
                members.member(&key, limits).ok_or(Halt::Declined)?;
            let value = self.node(member_depth, member_bytes, limits)?;
            // The official emulator reads a repeated key and a null `.value` its own way
            // ([`OfficialObject`]); such a file is read the long way.
            if members.holds(&key)
                || empty_keys.contains(&key)
                || (key == VALUE_KEY && value.is_nothing())
            {
                return Err(Halt::Declined);
            }
            if value.is_nothing() {
                empty_keys.insert(key.clone());
            }
            members.put(key, value);
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b'}') => {
                    self.at += 1;
                    return members.finish().ok_or(Halt::Declined);
                }
                _ => return Err(Halt::Syntax),
            }
        }
    }

    fn position(&mut self) -> (usize, usize) {
        let (from, mut line, mut column) = self.mark;
        for c in self.text[from..self.at].chars() {
            if c == '\n' {
                line += 1;
                column = 1;
            } else {
                column += 1;
            }
        }
        self.mark = (self.at, line, column);
        (line, column)
    }

    /// How a lone surrogate is read in a string: in a key or in a value.
    fn mode(&self, key: bool) -> Lone {
        match (self.lone, key) {
            (Lone::Frame, true) => Lone::ReplaceAll(INVALID),
            (Lone::ReplaceAll(_), _) | (_, false) => self.lone,
            (_, true) => Lone::Refuse,
        }
    }

    fn string(&mut self, key: bool) -> Result<String, ParseError> {
        let mode = self.mode(key);
        self.at += 1;
        let mut out = String::new();
        loop {
            let rest = &self.text[self.at..];
            let mut chars = rest.chars();
            let c = chars.next().ok_or(ParseError)?;
            self.at += c.len_utf8();
            let decoded = match c {
                '"' => {
                    return Ok(out);
                }
                '\\' => self.escape()?,
                '\u{0}'..='\u{1f}' => return Err(ParseError),
                c => Decoded::Char(c),
            };
            match decoded {
                Decoded::Char(c) => out.push(c),
                Decoded::Lone if self.lone == Lone::Frame && self.in_authvar() => {
                    return Err(ParseError)
                }
                Decoded::Lone => match mode {
                    Lone::Refuse => return Err(ParseError),
                    Lone::Replace(with) | Lone::ReplaceAll(with) => {
                        self.replaced = true;
                        out.push(with);
                    }
                    Lone::Frame => {
                        self.replaced = true;
                        out.push(if !key && self.at_frame_path() {
                            INVALID
                        } else {
                            '?'
                        });
                    }
                },
            }
        }
    }

    /// What an escape stands for.
    fn escape(&mut self) -> Result<Decoded, ParseError> {
        let c = self.peek().ok_or(ParseError)?;
        self.at += 1;
        let simple = |c: char| Ok(Decoded::Char(c));
        match c {
            b'"' => simple('"'),
            b'\\' => simple('\\'),
            b'/' => simple('/'),
            b'b' => simple('\u{8}'),
            b'f' => simple('\u{c}'),
            b'n' => simple('\n'),
            b'r' => simple('\r'),
            b't' => simple('\t'),
            b'u' => {
                let first = self.hex4()?;
                if (0xD800..0xDC00).contains(&first) {
                    let after_first = self.at;
                    let second = self
                        .expect("\\u")
                        .and_then(|()| self.hex4())
                        .ok()
                        .filter(|second| (0xDC00..0xE000).contains(second));
                    let Some(second) = second else {
                        // A high surrogate without its low one; what follows is read afresh.
                        self.at = after_first;
                        return Ok(Decoded::Lone);
                    };
                    let code = 0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00);
                    Ok(Decoded::Char(char::from_u32(code).ok_or(ParseError)?))
                } else if (0xDC00..0xE000).contains(&first) {
                    Ok(Decoded::Lone)
                } else {
                    Ok(Decoded::Char(char::from_u32(first).ok_or(ParseError)?))
                }
            }
            _ => Err(ParseError),
        }
    }

    fn hex4(&mut self) -> Result<u32, ParseError> {
        let digits = self.text.get(self.at..self.at + 4).ok_or(ParseError)?;
        if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ParseError);
        }
        self.at += 4;
        u32::from_str_radix(digits, 16).map_err(|_| ParseError)
    }

    fn number(&mut self) -> Result<Json, ParseError> {
        let start = self.at;
        if self.peek() == Some(b'-') {
            self.at += 1;
        }
        match self.peek() {
            Some(b'0') => self.at += 1,
            Some(b'1'..=b'9') => self.digits(),
            _ => return Err(ParseError),
        }
        let mut integral = true;
        if self.peek() == Some(b'.') {
            integral = false;
            self.at += 1;
            if !self.peek().is_some_and(|b| b.is_ascii_digit()) {
                return Err(ParseError);
            }
            self.digits();
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            integral = false;
            self.at += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.at += 1;
            }
            if !self.peek().is_some_and(|b| b.is_ascii_digit()) {
                return Err(ParseError);
            }
            self.digits();
        }
        let text = &self.text[start..self.at];
        if integral {
            if let Ok(int) = text.parse::<i64>() {
                self.last_number_is_iat = Some(true);
                return Ok(Json::Number(Number::Int(int)));
            }
        }
        self.last_number_is_iat = Some(!integral);
        // Beyond the i64 range an integer is a double, as the server stores it. Beyond the
        // double range the official emulator stores the string "Infinity" or "-Infinity".
        let double: f64 = text.parse().map_err(|_| ParseError)?;
        Ok(match Number::from_f64(double) {
            Some(number) => Json::Number(number),
            None if double < 0.0 => Json::string("-Infinity"),
            None => Json::string("Infinity"),
        })
    }

    fn digits(&mut self) {
        while self.peek().is_some_and(|b| b.is_ascii_digit()) {
            self.at += 1;
        }
    }
}

fn leaf(leaf: Leaf, limits: &Limits) -> Result<Built, Halt> {
    Built::leaf(leaf, limits).ok_or(Halt::Declined)
}

/// What a character or an escape of a string stands for.
enum Decoded {
    Char(char),
    /// A surrogate unit with no partner.
    Lone,
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;

    #[test]
    fn has_non_dot_key_matches_linear_scan_across_boundaries() {
        let cases: &[&[&str]] = &[
            &[],
            &[".priority"],
            &[".a", ".priority", ".sv", ".value", ".z"],
            &["", ".priority"],
            &["-", ".priority"],
            &[".priority", "/"],
            &[".priority", "a"],
            &["!", ".priority", "z"],
            &["a", "b"],
        ];
        for keys in cases {
            let map: BTreeMap<String, Json> =
                keys.iter().map(|k| ((*k).to_owned(), Json::Null)).collect();
            let expected = map.keys().any(|k| !k.starts_with('.'));
            assert_eq!(has_non_dot_key(&map), expected, "keys={keys:?}");
        }
    }

    #[test]
    fn parse_member_union_handles_wide_repeated_dot_keys_and_drops_leaf_when_child_added() {
        let repeats = 20_000;
        let mut text = String::from("{");
        for index in 0..repeats {
            write!(text, r#""a":{{".p{index}":1}},"#).unwrap();
        }
        text.push_str(r#""a":{".value":1},"a":{"child":2}}"#);
        let checks_before = HAS_NON_DOT_KEY_CHECKS.with(Cell::get);
        let merged = parse_member_union(&text, '?').unwrap();
        let checks_after = HAS_NON_DOT_KEY_CHECKS.with(Cell::get);
        let delta = checks_after.saturating_sub(checks_before);
        // Each object merge inspects only the two endpoints (2 keys), never scanning all N keys.
        assert!(
            delta >= 2 * repeats && delta <= 2 * (repeats + 4),
            "expected O(1) key checks per merge, saw {delta} checks for {repeats} repeats"
        );
        let Json::Object(root) = merged else {
            panic!("expected root object");
        };
        let Some(Json::Object(a)) = root.get("a") else {
            panic!("expected object under a");
        };
        assert_eq!(a.len(), repeats + 1);
        assert!(a.contains_key("child"));
        assert!(!a.contains_key(VALUE_KEY));
    }

    #[test]
    fn parse_node_declines_repeated_key_after_null_or_empty_value() {
        let limits = Limits {
            max_depth: 513,
            max_path_bytes: 2048,
            ..Limits::default()
        };
        for body in [
            r#"{"a":null,"a":1}"#,
            r#"{"a":null,"a":null}"#,
            r#"{"a":{},"a":1}"#,
            r#"{"a":{".priority":null},"a":1}"#,
        ] {
            let read = parse_node(body, &limits, Some('?')).unwrap();
            assert!(
                matches!(read, Read::Declined),
                "expected Read::Declined for {body}"
            );
        }
    }
}
