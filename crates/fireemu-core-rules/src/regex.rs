//! A small RE2-style regular expression engine for `string.matches()` / `string.replace()`.
//!
//! Supported syntax: literals, `.`, character classes (`[abc]`, `[^a-z]`, `\d \w \s` and
//! their negations, ASCII POSIX classes `[[:alpha:]]` and Unicode classes `\p{L}`, also inside
//! classes), anchors `^` `$`, capturing groups `( )` and non-capturing `(?: )`, the inline
//! flags `(?i)` / `(?s)` / `(?m)`, alternation `|`, quantifiers `* + ? {n} {n,} {n,m}` with
//! lazy variants, `\0` / zero-prefixed octal escapes, and `\xHH` / `\x{H...}` escapes. RE2
//! has no backreferences and no lookarounds, and neither does this: both are compile errors,
//! which is what the official runtime reports for the same patterns.
//!
//! Matching is backtracking over chars with a step budget, so pathological patterns fail
//! closed instead of hanging (`matches()` is a full match, as in the Rules language).
//! `replace()` expands `$0` / `$1` ... and `$$` in the replacement, as the official
//! runtime does.

use core::cell::{Cell, RefCell};
use core::fmt;
use std::collections::HashMap;
use std::sync::Arc;

use crate::value::Piece;

/// Compilation error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegexError(pub String);

/// fireemu's own bounds on a pattern (its length and nesting), which keep compilation and
/// matching within a request thread's stack. The official emulator compiles such a pattern.
const PATTERN_TOO_LONG: &str = "pattern too long";
const PATTERN_NESTING_TOO_DEEP: &str = "pattern nesting too deep";
const PARSER_NESTING_GUARD: &str = "recursive parser nesting guard exceeded";
/// A lone surrogate unit as a class member is not modelled (no observation says what it
/// matches), so it is a bound of fireemu's too: the request fails closed where it is evaluated.
const LONE_SURROGATE_IN_CLASS: &str = "a lone surrogate in a class";

impl RegexError {
    /// Whether the pattern exceeds one of fireemu's own bounds rather than being malformed.
    #[must_use]
    pub fn is_fireemu_limit(&self) -> bool {
        matches!(
            self.0.as_str(),
            PATTERN_TOO_LONG
                | PATTERN_NESTING_TOO_DEEP
                | PARSER_NESTING_GUARD
                | LONE_SURROGATE_IN_CLASS
        )
    }
}

impl RegexError {
    /// Whether the pattern holds a lone surrogate unit as a class member, which fireemu does
    /// not model; the rest of such a pattern is not judged.
    #[must_use]
    pub(crate) fn is_lone_surrogate_in_class(&self) -> bool {
        self.0 == LONE_SURROGATE_IN_CLASS
    }
}

impl fmt::Display for RegexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid regular expression: {}", self.0)
    }
}

impl std::error::Error for RegexError {}

pub(crate) fn escape_diagnostic_text(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        if character.is_control() {
            escaped.extend(character.escape_debug());
        } else if character.is_ascii() {
            escaped.push(character);
        } else {
            escaped.extend(character.escape_default());
        }
    }
    escaped
}

/// Runtime failure while executing a compiled regular expression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegexRuntimeError {
    /// The matcher consumed more backtracking steps than its safety limit permits.
    StepBudgetExceeded {
        /// Steps observed when the limit was detected.
        current: u64,
        /// Maximum permitted steps.
        maximum: u64,
    },
    /// Recursive matcher frames exceeded the stack-safety limit.
    DepthBudgetExceeded {
        /// Logical matcher depth observed when the limit was detected.
        current: u64,
        /// Maximum permitted logical matcher depth.
        maximum: u64,
    },
}

impl fmt::Display for RegexRuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StepBudgetExceeded { current, maximum } => {
                write!(
                    f,
                    "regular expression step budget exceeded: {current} > {maximum}"
                )
            }
            Self::DepthBudgetExceeded { current, maximum } => {
                write!(
                    f,
                    "regular expression depth budget exceeded: {current} > {maximum}"
                )
            }
        }
    }
}

impl std::error::Error for RegexRuntimeError {}

/// Production observations used to verify bounded matcher behavior without duplicating it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegexMatchDiagnostics {
    /// The same result returned by [`Regex::is_full_match`].
    pub result: Result<bool, RegexRuntimeError>,
    /// Total matcher steps charged before the result.
    pub charged_steps: u64,
    /// Greatest simultaneously active logical matcher depth.
    pub maximum_depth: u64,
    /// One-character alternative branches inspected by the deterministic matcher.
    pub attempted_branch_probes: u64,
    /// Attempted alternative probes that consumed a matcher step.
    pub charged_branch_probes: u64,
    /// Matcher-time syntax-tree nodes visited to rediscover structural properties.
    pub structure_nodes_visited: u64,
    /// Capture slots copied while saving matcher state.
    pub capture_slots_copied: u64,
}

/// Maximum backtracking steps per match attempt.
const STEP_BUDGET: u64 = 200_000;

/// Maximum simultaneously active matcher functions. This bounds native stack use even when
/// a linear match consumes a long subject without exhausting the step budget.
const DEPTH_BUDGET: u64 = 32;

/// Maximum nested groups accepted while compiling a pattern.
const PARSE_DEPTH_BUDGET: u64 = 8;

/// How deep [`Regex::check_syntax_beyond_bounds`] follows groups: a stack-safe depth on any
/// thread, far beyond what a practical pattern nests.
const SYNTAX_CHECK_DEPTH: u64 = 128;

#[derive(Debug, Clone, PartialEq)]
enum Node {
    Char(char),
    /// A lone surrogate unit written in the pattern (the official emulator's reading): it
    /// matches that unit in the subject and nothing else.
    LoneUnit(u16),
    Any,
    Class {
        negated: bool,
        items: Vec<ClassItem>,
    },
    /// A `Char`, `Any` or `Class` leaf written where inline flags were in force. Every other
    /// leaf is read without flags.
    Flagged(Flags, Box<Node>),
    /// `^`: the start of the text, or of a line under `(?m)`.
    Start,
    /// `$`: the end of the text, or of a line under `(?m)`.
    End,
    /// `\A`, `\z`, `\b` and `\B`.
    Assert(Assertion),
    /// `Some(i)`: the `i`-th capturing group (1-based); `None`: `(?: )`.
    Group(Option<usize>, Box<Node>),
    Alt(Vec<Node>),
    Seq(Vec<Node>),
    Repeat {
        node: Box<Node>,
        min: usize,
        max: Option<usize>,
        greedy: bool,
    },
}

#[derive(Debug, Clone, PartialEq)]
enum ClassItem {
    Range(char, char),
    Digit(bool),
    Word(bool),
    Space(bool),
    /// A named ASCII class (`[:alpha:]`), distinct from Unicode properties.
    /// `false` complements the class after any simple case folding.
    Posix(AsciiClass, bool),
    /// A Unicode class (`\p{L}`), with `false` for the negated form.
    Named(NamedClass, bool),
}

/// The exact ASCII sets and lowercase names in RE2's POSIX class table.
/// Do not resolve these through Unicode property aliases such as `L` or `Lu`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AsciiClass {
    Alnum,
    Alpha,
    Ascii,
    Blank,
    Control,
    Digit,
    Graph,
    Lower,
    Print,
    Punct,
    Space,
    Upper,
    Word,
    HexDigit,
}

impl AsciiClass {
    fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "alnum" => Self::Alnum,
            "alpha" => Self::Alpha,
            "ascii" => Self::Ascii,
            "blank" => Self::Blank,
            "cntrl" => Self::Control,
            "digit" => Self::Digit,
            "graph" => Self::Graph,
            "lower" => Self::Lower,
            "print" => Self::Print,
            "punct" => Self::Punct,
            "space" => Self::Space,
            "upper" => Self::Upper,
            "word" => Self::Word,
            "xdigit" => Self::HexDigit,
            _ => return None,
        })
    }

    fn contains(self, c: char) -> bool {
        match self {
            Self::Alnum => c.is_ascii_alphanumeric(),
            Self::Alpha => c.is_ascii_alphabetic(),
            Self::Ascii => c.is_ascii(),
            Self::Blank => matches!(c, ' ' | '\t'),
            Self::Control => c.is_ascii_control(),
            Self::Digit => c.is_ascii_digit(),
            Self::Graph => c.is_ascii_graphic(),
            Self::Lower => c.is_ascii_lowercase(),
            Self::Print => matches!(c, ' '..='~'),
            Self::Punct => c.is_ascii_punctuation(),
            // POSIX space includes VT; Perl \s below deliberately does not.
            Self::Space => matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0B' | '\x0C'),
            Self::Upper => c.is_ascii_uppercase(),
            Self::Word => c.is_ascii_alphanumeric() || c == '_',
            Self::HexDigit => c.is_ascii_hexdigit(),
        }
    }

    fn contains_folded(self, c: char, case_insensitive: bool) -> bool {
        if !case_insensitive {
            return self.contains(c);
        }
        // The only non-ASCII members of simple-fold cycles containing ASCII are
        // long s (S/s) and Kelvin sign (K/k). Full Unicode upper/lower expansion is
        // not simple folding: it would also turn e.g. sharp s into two ASCII S's.
        let c = match c {
            '\u{017f}' => 's',
            '\u{212a}' => 'k',
            other => other,
        };
        self.contains(c)
            || self.contains(c.to_ascii_lowercase())
            || self.contains(c.to_ascii_uppercase())
    }
}

/// Unicode property names recognized by the existing subset; not POSIX class names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NamedClass {
    /// `\p{L}`, `\p{Alpha}` (existing property aliases).
    Alpha,
    /// `\p{Nd}`.
    Digit,
    /// `\p{Alnum}` (existing alias).
    Alnum,
    /// `\p{Zs}`, `\p{Space}` (existing subset).
    Space,
    /// `\p{Lu}`.
    Upper,
    /// `\p{Ll}`.
    Lower,
    /// `\p{P}`.
    Punct,
    /// Existing `\p{XDigit}` alias.
    HexDigit,
    /// Existing `\p{Word}` alias.
    Word,
    /// `\p{N}`
    Number,
    /// Existing `\p{ASCII}` alias.
    Ascii,
    /// `\p{Cc}` and existing aliases.
    Control,
    /// Existing `\p{Print}` alias.
    Print,
    /// Existing `\p{Graph}` alias.
    Graph,
    /// Existing `\p{Blank}` alias.
    Blank,
}

impl NamedClass {
    fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "alpha" | "Alpha" | "L" | "Letter" => Self::Alpha,
            "digit" | "Nd" => Self::Digit,
            "alnum" | "Alnum" => Self::Alnum,
            "space" | "Space" | "Zs" | "White_Space" => Self::Space,
            "upper" | "Upper" | "Lu" => Self::Upper,
            "lower" | "Lower" | "Ll" => Self::Lower,
            "punct" | "Punct" | "P" => Self::Punct,
            "xdigit" | "XDigit" => Self::HexDigit,
            "word" | "Word" => Self::Word,
            "N" | "Number" => Self::Number,
            "ascii" | "ASCII" => Self::Ascii,
            "cntrl" | "Cc" => Self::Control,
            "print" | "Print" => Self::Print,
            "graph" | "Graph" => Self::Graph,
            "blank" | "Blank" => Self::Blank,
            _ => return None,
        })
    }

    fn contains(self, c: char) -> bool {
        match self {
            Self::Alpha => c.is_alphabetic(),
            Self::Digit => c.is_numeric() && c.is_ascii_digit(),
            Self::Alnum => c.is_alphanumeric(),
            Self::Space => c.is_whitespace(),
            Self::Upper => c.is_uppercase(),
            Self::Lower => c.is_lowercase(),
            Self::Punct => c.is_ascii_punctuation(),
            Self::HexDigit => c.is_ascii_hexdigit(),
            Self::Word => c.is_alphanumeric() || c == '_',
            Self::Number => c.is_numeric(),
            Self::Ascii => c.is_ascii(),
            Self::Control => c.is_control(),
            Self::Print => !c.is_control(),
            Self::Graph => !c.is_control() && !c.is_whitespace(),
            Self::Blank => c == ' ' || c == '\t',
        }
    }
}

/// A zero-width assertion written as an escape (RE2's, as the official emulator reads them,
/// measured 2026-12-06: a word character is an ASCII letter, digit or `_`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Assertion {
    /// `\A`: the start of the text.
    TextStart,
    /// `\z`: the end of the text.
    TextEnd,
    /// `^` under `(?m)`: the start of the text or just after a newline.
    LineStart,
    /// `$` under `(?m)`: the end of the text or just before a newline.
    LineEnd,
    /// `\b`: a word character on exactly one side.
    WordBoundary,
    /// `\B`: a word character on both sides or on neither.
    NotWordBoundary,
}

/// The `i` and `s` flags an inline `(?flags)` group puts in force for the leaves in its scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Flags {
    /// `i`: ASCII and Unicode case folding on literals and classes.
    case_insensitive: bool,
    /// `s`: `.` also matches a newline.
    dot_all: bool,
}

/// The span of each capturing group in the current match attempt, indexed 1-based.
type Captures = Vec<Option<(usize, usize)>>;

#[derive(Debug, Clone)]
enum AtomicLeaf {
    Char(char),
    LoneUnit(u16),
    Any,
    Class {
        negated: bool,
        items: Vec<ClassItem>,
    },
    /// A leaf read under inline flags ([`Node::Flagged`]).
    Flagged(Flags, Box<AtomicLeaf>),
}

#[derive(Debug, Clone)]
struct NodeAnalysis {
    deterministic: bool,
    single_leaf: Option<AtomicLeaf>,
}

/// A compiled pattern.
#[derive(Debug, Clone)]
pub struct Regex {
    node: Arc<Node>,
    analysis: Arc<HashMap<usize, NodeAnalysis>>,
    groups: usize,
}

impl PartialEq for Regex {
    fn eq(&self, other: &Self) -> bool {
        // The tree holds everything a pattern means: each capturing group carries its index.
        self.node == other.node
    }
}

struct Parser<'a> {
    chars: Vec<char>,
    /// For a pattern given as pieces: the lone unit each position stands for (the position
    /// itself holds U+FFFD and is never read as a character).
    lone_at: Vec<Option<u16>>,
    pos: usize,
    flags: Flags,
    /// `m` where the parser is: an inline `(?m)` holds to the end of its group, and
    /// `(?m:...)` within the group only (RE2's scoping; `i` and `s` apply pattern-wide).
    multi_line: bool,
    groups: usize,
    depth: u64,
    /// The deepest group nesting this parse may enter.
    depth_budget: u64,
    _src: &'a str,
}

impl Parser<'_> {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<char> {
        let c = self.peek();
        self.pos += 1;
        c
    }

    /// A lone surrogate cannot be a class member or a range end (no escape names one).
    fn reject_lone_in_class(&self) -> Result<(), RegexError> {
        if self.lone_at.get(self.pos - 1).copied().flatten().is_some() {
            return Err(RegexError(LONE_SURROGATE_IN_CLASS.into()));
        }
        Ok(())
    }

    fn parse_alt(&mut self) -> Result<Node, RegexError> {
        let mut branches = vec![self.parse_seq()?];
        while self.peek() == Some('|') {
            self.pos += 1;
            branches.push(self.parse_seq()?);
        }
        Ok(if branches.len() == 1 {
            branches.remove(0)
        } else {
            Node::Alt(branches)
        })
    }

    fn parse_seq(&mut self) -> Result<Node, RegexError> {
        let mut items = Vec::new();
        while let Some(c) = self.peek() {
            if c == '|' || c == ')' {
                break;
            }
            let atom = self.parse_atom()?;
            items.push(self.parse_quantifier(atom)?);
        }
        Ok(Node::Seq(items))
    }

    fn parse_quantifier(&mut self, atom: Node) -> Result<Node, RegexError> {
        let (min, max) = match self.peek() {
            Some('*') => (0, None),
            Some('+') => (1, None),
            Some('?') => (0, Some(1)),
            Some('{') => {
                let save = self.pos;
                self.pos += 1;
                let mut digits = String::new();
                while let Some(d) = self.peek().filter(char::is_ascii_digit) {
                    digits.push(d);
                    self.pos += 1;
                }
                if digits.is_empty() {
                    self.pos = save;
                    return Ok(atom);
                }
                let min: usize = digits
                    .parse()
                    .map_err(|_| RegexError("bad repeat".into()))?;
                let max = if self.peek() == Some(',') {
                    self.pos += 1;
                    let mut more = String::new();
                    while let Some(d) = self.peek().filter(char::is_ascii_digit) {
                        more.push(d);
                        self.pos += 1;
                    }
                    if more.is_empty() {
                        None
                    } else {
                        Some(more.parse().map_err(|_| RegexError("bad repeat".into()))?)
                    }
                } else {
                    Some(min)
                };
                if self.peek() != Some('}') {
                    return Err(RegexError("unterminated repeat".into()));
                }
                if max.is_some_and(|m| m < min) || min > 1000 || max.is_some_and(|m| m > 1000) {
                    return Err(RegexError("repeat out of range".into()));
                }
                (min, max)
            }
            _ => return Ok(atom),
        };
        self.pos += 1;
        let greedy = if self.peek() == Some('?') {
            self.pos += 1;
            false
        } else {
            true
        };
        Ok(Node::Repeat {
            node: Box::new(atom),
            min,
            max,
            greedy,
        })
    }

    /// One atom; a character, `.` or class leaf carries the flags in force where it is written.
    fn parse_atom(&mut self) -> Result<Node, RegexError> {
        let flags = self.flags;
        let atom = self.parse_unflagged_atom()?;
        Ok(match atom {
            Node::Char(_) | Node::Any | Node::Class { .. } if flags != Flags::default() => {
                Node::Flagged(flags, Box::new(atom))
            }
            atom => atom,
        })
    }

    fn parse_unflagged_atom(&mut self) -> Result<Node, RegexError> {
        let c = self
            .bump()
            .ok_or_else(|| RegexError("unexpected end".into()))?;
        Ok(match c {
            '.' => Node::Any,
            '^' if self.multi_line => Node::Assert(Assertion::LineStart),
            '$' if self.multi_line => Node::Assert(Assertion::LineEnd),
            '^' => Node::Start,
            '$' => Node::End,
            '(' => self.parse_group()?,
            ')' => return Err(RegexError("unmatched )".into())),
            '[' => self.parse_class()?,
            '\\' => self.parse_escape(false)?,
            '*' | '+' | '?' => return Err(RegexError(format!("nothing to repeat before {c}"))),
            other => match self.lone_at.get(self.pos - 1).copied().flatten() {
                Some(unit) => Node::LoneUnit(unit),
                None => Node::Char(other),
            },
        })
    }

    fn parse_group(&mut self) -> Result<Node, RegexError> {
        let current = self.depth.saturating_add(1);
        if current > self.depth_budget {
            return Err(RegexError(PARSER_NESTING_GUARD.into()));
        }
        self.depth = current;
        let result = self.parse_group_inner();
        self.depth = self.depth.saturating_sub(1);
        result
    }

    fn parse_group_inner(&mut self) -> Result<Node, RegexError> {
        let outer_flags = self.flags;
        let outer_multi_line = self.multi_line;
        let mut index = Some(0);
        if self.peek() == Some('?') {
            self.pos += 1;
            index = None;
            match self.peek() {
                Some(':') => {
                    self.pos += 1;
                }
                // RE2 has neither lookaround nor named backreferences.
                Some('=' | '!' | '<' | '>' | 'P') => {
                    return Err(RegexError("lookarounds are not supported".into()));
                }
                Some(_) => {
                    // `(?flags)` sets them to the end of the enclosing group, and
                    // `(?flags:...)` opens a non-capturing group and sets them within it
                    // (RE2's scope): the group restores what it found when it closes.
                    let mut negate = false;
                    loop {
                        match self.bump() {
                            Some('i') => self.flags.case_insensitive = !negate,
                            Some('s') => self.flags.dot_all = !negate,
                            Some('m') => self.multi_line = !negate,
                            Some('U') => {}
                            Some('-') => negate = true,
                            Some(':') => break,
                            Some(')') => return Ok(Node::Seq(Vec::new())),
                            _ => return Err(RegexError("bad group flags".into())),
                        }
                    }
                }
                None => return Err(RegexError("bad group".into())),
            }
        }
        if index.is_some() {
            self.groups += 1;
            index = Some(self.groups);
        }
        let inner = self.parse_alt()?;
        if self.bump() != Some(')') {
            return Err(RegexError("unterminated group".into()));
        }
        self.flags = outer_flags;
        self.multi_line = outer_multi_line;
        Ok(Node::Group(index, Box::new(inner)))
    }

    fn parse_escape(&mut self, in_class: bool) -> Result<Node, RegexError> {
        let e = self
            .bump()
            .ok_or_else(|| RegexError("dangling escape".into()))?;
        Ok(match e {
            'd' => Node::Class {
                negated: false,
                items: vec![ClassItem::Digit(true)],
            },
            'D' => Node::Class {
                negated: false,
                items: vec![ClassItem::Digit(false)],
            },
            'w' => Node::Class {
                negated: false,
                items: vec![ClassItem::Word(true)],
            },
            'W' => Node::Class {
                negated: false,
                items: vec![ClassItem::Word(false)],
            },
            's' => Node::Class {
                negated: false,
                items: vec![ClassItem::Space(true)],
            },
            'S' => Node::Class {
                negated: false,
                items: vec![ClassItem::Space(false)],
            },
            'n' => Node::Char('\n'),
            't' => Node::Char('\t'),
            'r' => Node::Char('\r'),
            'f' => Node::Char('\u{c}'),
            'v' => Node::Char('\u{b}'),
            'a' => Node::Char('\u{7}'),
            'x' => Node::Char(self.parse_hex_escape()?),
            'p' | 'P' => Node::Class {
                negated: false,
                items: vec![ClassItem::Named(self.parse_unicode_class()?, e == 'p')],
            },
            '0' => Node::Char(self.parse_zero_prefixed_octal_escape()?),
            // A digit after a backslash is a backreference, which RE2 does not have.
            '1'..='9' => return Err(RegexError("backreferences are not supported".into())),
            'b' | 'B' | 'A' | 'z' => {
                if in_class {
                    return Err(RegexError("invalid escape in class".into()));
                }
                Node::Assert(match e {
                    'b' => Assertion::WordBoundary,
                    'B' => Assertion::NotWordBoundary,
                    'A' => Assertion::TextStart,
                    _ => Assertion::TextEnd,
                })
            }
            other if other.is_ascii_punctuation() || other == ' ' => Node::Char(other),
            other => return Err(RegexError(format!("unknown escape \\{other}"))),
        })
    }

    /// `\0`, followed by up to two octal digits. A following `8` or `9` begins the next
    /// literal atom, as in the official RE2 runtime.
    fn parse_zero_prefixed_octal_escape(&mut self) -> Result<char, RegexError> {
        let mut value = 0;
        for _ in 0..2 {
            let Some(digit) = self
                .peek()
                .filter(|character| matches!(character, '0'..='7'))
            else {
                break;
            };
            let _ = self.bump();
            value = value * 8 + digit.to_digit(8).unwrap_or(0);
        }
        char::from_u32(value).ok_or_else(|| RegexError("octal escape names no character".into()))
    }

    /// `\xHH` or `\x{H...}`.
    fn parse_hex_escape(&mut self) -> Result<char, RegexError> {
        let mut digits = String::new();
        if self.peek() == Some('{') {
            self.pos += 1;
            while let Some(c) = self.peek().filter(char::is_ascii_hexdigit) {
                digits.push(c);
                self.pos += 1;
            }
            if self.bump() != Some('}') {
                return Err(RegexError("unterminated \\x{...}".into()));
            }
        } else {
            for _ in 0..2 {
                match self.peek().filter(char::is_ascii_hexdigit) {
                    Some(c) => {
                        digits.push(c);
                        self.pos += 1;
                    }
                    None => return Err(RegexError("\\x needs two hex digits".into())),
                }
            }
        }
        u32::from_str_radix(&digits, 16)
            .ok()
            .and_then(char::from_u32)
            .ok_or_else(|| RegexError("\\x names no character".into()))
    }

    /// `\p{Name}` or the one-letter `\pL`.
    fn parse_unicode_class(&mut self) -> Result<NamedClass, RegexError> {
        let mut name = String::new();
        if self.peek() == Some('{') {
            self.pos += 1;
            while let Some(c) = self.peek().filter(|c| *c != '}') {
                name.push(c);
                self.pos += 1;
            }
            if self.bump() != Some('}') {
                return Err(RegexError("unterminated \\p{...}".into()));
            }
        } else {
            name.push(
                self.bump()
                    .ok_or_else(|| RegexError("dangling \\p".into()))?,
            );
        }
        NamedClass::parse(&name).ok_or_else(|| RegexError(format!("unknown class \\p{{{name}}}")))
    }

    fn parse_class(&mut self) -> Result<Node, RegexError> {
        let negated = if self.peek() == Some('^') {
            self.pos += 1;
            true
        } else {
            false
        };
        let mut items = Vec::new();
        let mut first = true;
        loop {
            // `[:name:]` is only a POSIX class inside a class, and only in that exact form.
            if self.peek() == Some('[') && self.chars.get(self.pos + 1) == Some(&':') {
                let save = self.pos;
                self.pos += 2;
                let negated_item = if self.peek() == Some('^') {
                    self.pos += 1;
                    true
                } else {
                    false
                };
                let mut name = String::new();
                while let Some(c) = self.peek().filter(char::is_ascii_alphanumeric) {
                    name.push(c);
                    self.pos += 1;
                }
                if self.peek() == Some(':') && self.chars.get(self.pos + 1) == Some(&']') {
                    self.pos += 2;
                    let class = AsciiClass::parse(&name)
                        .ok_or_else(|| RegexError(format!("unknown POSIX class [:{name}:]")))?;
                    items.push(ClassItem::Posix(class, !negated_item));
                    first = false;
                    continue;
                }
                self.pos = save;
            }
            let c = self
                .bump()
                .ok_or_else(|| RegexError("unterminated class".into()))?;
            self.reject_lone_in_class()?;
            if c == ']' && !first {
                break;
            }
            first = false;
            let lo = if c == '\\' {
                match self.parse_escape(true)? {
                    Node::Char(ch) => ch,
                    Node::Class { items: sub, .. } => {
                        items.extend(sub);
                        continue;
                    }
                    _ => return Err(RegexError("bad class escape".into())),
                }
            } else {
                c
            };
            if self.peek() == Some('-') && self.chars.get(self.pos + 1).is_some_and(|n| *n != ']') {
                self.pos += 1;
                let hi = self
                    .bump()
                    .ok_or_else(|| RegexError("unterminated range".into()))?;
                self.reject_lone_in_class()?;
                let hi = if hi == '\\' {
                    match self.parse_escape(true)? {
                        Node::Char(ch) => ch,
                        _ => return Err(RegexError("bad range end".into())),
                    }
                } else {
                    hi
                };
                if hi < lo {
                    return Err(RegexError("invalid range".into()));
                }
                items.push(ClassItem::Range(lo, hi));
            } else {
                items.push(ClassItem::Range(lo, lo));
            }
        }
        Ok(Node::Class { negated, items })
    }
}

fn node_key(node: &Node) -> usize {
    std::ptr::from_ref(node).addr()
}

fn analyze_node(node: &Node, analyses: &mut HashMap<usize, NodeAnalysis>) -> NodeAnalysis {
    let metadata = match node {
        Node::Char(character) => NodeAnalysis {
            deterministic: true,
            single_leaf: Some(AtomicLeaf::Char(*character)),
        },
        Node::LoneUnit(unit) => NodeAnalysis {
            deterministic: true,
            single_leaf: Some(AtomicLeaf::LoneUnit(*unit)),
        },
        Node::Any => NodeAnalysis {
            deterministic: true,
            single_leaf: Some(AtomicLeaf::Any),
        },
        Node::Class { negated, items } => NodeAnalysis {
            deterministic: true,
            single_leaf: Some(AtomicLeaf::Class {
                negated: *negated,
                items: items.clone(),
            }),
        },
        Node::Flagged(flags, leaf) => NodeAnalysis {
            deterministic: true,
            single_leaf: analyze_node(leaf, analyses)
                .single_leaf
                .map(|leaf| AtomicLeaf::Flagged(*flags, Box::new(leaf))),
        },
        Node::Start | Node::End | Node::Assert(_) => NodeAnalysis {
            deterministic: true,
            single_leaf: None,
        },
        Node::Group(index, inner) => {
            let inner = analyze_node(inner, analyses);
            NodeAnalysis {
                deterministic: inner.deterministic,
                single_leaf: index.is_none().then_some(inner.single_leaf).flatten(),
            }
        }
        Node::Seq(items) => {
            let children = items
                .iter()
                .map(|item| analyze_node(item, analyses))
                .collect::<Vec<_>>();
            NodeAnalysis {
                deterministic: children.iter().all(|child| child.deterministic),
                single_leaf: match children.as_slice() {
                    [child] => child.single_leaf.clone(),
                    _ => None,
                },
            }
        }
        Node::Alt(branches) => {
            let children = branches
                .iter()
                .map(|branch| analyze_node(branch, analyses))
                .collect::<Vec<_>>();
            NodeAnalysis {
                deterministic: !children.is_empty()
                    && children.iter().all(|child| child.single_leaf.is_some()),
                single_leaf: None,
            }
        }
        Node::Repeat { node, .. } => {
            analyze_node(node, analyses);
            NodeAnalysis {
                deterministic: false,
                single_leaf: None,
            }
        }
    };
    analyses.insert(node_key(node), metadata.clone());
    metadata
}

impl Regex {
    /// Compiles a pattern.
    pub fn new(pattern: &str) -> Result<Self, RegexError> {
        Self::compile(pattern, &pattern.chars().collect::<Vec<char>>(), &[])
    }

    /// Compiles a pattern given as pieces, where a lone surrogate unit is a literal that
    /// matches that unit alone (the official emulator's reading; production fails the rule).
    pub(crate) fn from_pieces(pattern: &[Piece]) -> Result<Self, RegexError> {
        let text: String = pattern
            .iter()
            .map(|piece| match piece {
                Piece::Char(c) => *c,
                Piece::Lone(_) => char::REPLACEMENT_CHARACTER,
            })
            .collect();
        let lone_at: Vec<Option<u16>> = pattern
            .iter()
            .map(|piece| match piece {
                Piece::Char(_) => None,
                Piece::Lone(unit) => Some(*unit),
            })
            .collect();
        Self::compile(&text, &text.chars().collect::<Vec<char>>(), &lone_at)
    }

    /// Whether a pattern that exceeds one of fireemu's own bounds is otherwise well formed:
    /// it is parsed without the length bound or the nesting preflight, up to
    /// [`SYNTAX_CHECK_DEPTH`] groups deep. `Err` holds the syntax error, or the nesting guard
    /// for a pattern deeper than that, whose syntax cannot be judged.
    pub(crate) fn check_syntax_beyond_bounds(pattern: &str) -> Result<(), RegexError> {
        let (chars, lone_at) = expand_quoted_literals(&pattern.chars().collect::<Vec<char>>(), &[]);
        let mut p = Parser {
            lone_at,
            pos: 0,
            flags: Flags::default(),
            multi_line: false,
            groups: 0,
            depth: 0,
            depth_budget: SYNTAX_CHECK_DEPTH,
            _src: pattern,
            chars,
        };
        p.parse_alt()?;
        if p.pos < p.chars.len() {
            return Err(RegexError("unexpected )".into()));
        }
        Ok(())
    }

    fn compile(pattern: &str, chars: &[char], lone_at: &[Option<u16>]) -> Result<Self, RegexError> {
        if pattern.len() > 2048 {
            return Err(RegexError(PATTERN_TOO_LONG.into()));
        }
        let (chars, lone_at) = expand_quoted_literals(chars, lone_at);
        check_pattern_nesting(&chars.iter().collect::<String>())?;
        let mut p = Parser {
            chars,
            lone_at,
            pos: 0,
            flags: Flags::default(),
            multi_line: false,
            groups: 0,
            depth: 0,
            depth_budget: PARSE_DEPTH_BUDGET,
            _src: pattern,
        };
        let node = Arc::new(p.parse_alt()?);
        if p.pos < p.chars.len() {
            return Err(RegexError("unexpected )".into()));
        }
        let mut analysis = HashMap::new();
        analyze_node(&node, &mut analysis);
        Ok(Self {
            node,
            analysis: Arc::new(analysis),
            groups: p.groups,
        })
    }

    /// Whether the whole of `text` matches (Rules `matches()` semantics).
    pub fn is_full_match(&self, text: &str) -> Result<bool, RegexRuntimeError> {
        self.full_match_diagnostics(text).result
    }

    /// Runs a full match and returns its production budget observations.
    ///
    /// This is intended for conformance verification and diagnostics. The result is exactly
    /// the one returned by [`Self::is_full_match`].
    #[must_use]
    pub fn full_match_diagnostics(&self, text: &str) -> RegexMatchDiagnostics {
        let chars: Vec<u32> = if text.len() >= 32 && text.is_ascii() {
            text.as_bytes().iter().copied().map(u32::from).collect()
        } else {
            text.chars().map(|c| c as u32).collect()
        };
        self.full_match_elements(&chars)
    }

    /// Whether the whole of a string of pieces matches: a lone unit is one element that `.`
    /// and the complement classes match and no escape, class member or literal names.
    pub(crate) fn is_full_match_pieces(
        &self,
        subject: &[Piece],
    ) -> Result<bool, RegexRuntimeError> {
        let elements: Vec<u32> = subject.iter().copied().map(element_of_piece).collect();
        self.full_match_elements(&elements).result
    }

    fn full_match_elements(&self, chars: &[u32]) -> RegexMatchDiagnostics {
        let steps = Cell::new(0);
        let depth = Cell::new(0);
        let peak_depth = Cell::new(0);
        let attempted_branch_probes = Cell::new(0);
        let charged_branch_probes = Cell::new(0);
        let structure_nodes_visited = Cell::new(0);
        let capture_slots_copied = Cell::new(0);
        let caps = RefCell::new(if self.groups == 0 {
            Vec::new()
        } else {
            vec![None; self.groups + 1]
        });
        let ctx = MatchContext {
            chars,
            steps: &steps,
            depth: &depth,
            peak_depth: &peak_depth,
            attempted_branch_probes: &attempted_branch_probes,
            charged_branch_probes: &charged_branch_probes,
            capture_slots_copied: &capture_slots_copied,
            caps: &caps,
            analysis: &self.analysis,
        };
        let result = match_node(&self.node, &ctx, 0, &mut |end| Ok(end == chars.len()));
        RegexMatchDiagnostics {
            result,
            charged_steps: steps.get(),
            maximum_depth: peak_depth.get(),
            attempted_branch_probes: attempted_branch_probes.get(),
            charged_branch_probes: charged_branch_probes.get(),
            structure_nodes_visited: structure_nodes_visited.get(),
            capture_slots_copied: capture_slots_copied.get(),
        }
    }

    /// Replaces every non-overlapping match, expanding `$0` / `$1` ... and `$$` in
    /// `replacement`, as the official runtime's `replace()` does.
    pub fn replace_all(&self, text: &str, replacement: &str) -> Result<String, RegexRuntimeError> {
        let subject: Vec<Piece> = text.chars().map(Piece::Char).collect();
        let replacement: Vec<Piece> = replacement.chars().map(Piece::Char).collect();
        let replaced = self.replace_all_pieces(&subject, &replacement)?;
        Ok(replaced
            .iter()
            .map(|piece| match piece {
                Piece::Char(c) => *c,
                Piece::Lone(_) => char::REPLACEMENT_CHARACTER,
            })
            .collect())
    }

    /// [`Self::replace_all`] over pieces: a lone unit is one element of the subject and may be
    /// part of the replacement.
    pub(crate) fn replace_all_pieces(
        &self,
        subject: &[Piece],
        replacement: &[Piece],
    ) -> Result<Vec<Piece>, RegexRuntimeError> {
        let chars: Vec<u32> = subject.iter().copied().map(element_of_piece).collect();
        let mut out: Vec<Piece> = Vec::new();
        let mut i = 0;
        let steps = Cell::new(0);
        let depth = Cell::new(0);
        let peak_depth = Cell::new(0);
        let attempted_branch_probes = Cell::new(0);
        let charged_branch_probes = Cell::new(0);
        let capture_slots_copied = Cell::new(0);
        while i <= chars.len() {
            let caps = RefCell::new(if self.groups == 0 {
                Vec::new()
            } else {
                vec![None; self.groups + 1]
            });
            let ctx = MatchContext {
                chars: &chars,
                steps: &steps,
                depth: &depth,
                peak_depth: &peak_depth,
                attempted_branch_probes: &attempted_branch_probes,
                charged_branch_probes: &charged_branch_probes,
                capture_slots_copied: &capture_slots_copied,
                caps: &caps,
                analysis: &self.analysis,
            };
            let mut best: Option<(usize, Captures)> = None;
            let found = match_node(&self.node, &ctx, i, &mut |end| {
                best = Some((end, clone_current_captures(&ctx)));
                Ok(true)
            })?;
            match (found, best) {
                (true, Some((end, groups))) if end > i => {
                    out.extend(expand(replacement, subject, i, end, &groups));
                    i = end;
                }
                (true, Some((end, groups))) => {
                    // Empty match: emit the replacement and advance one char.
                    out.extend(expand(replacement, subject, i, end, &groups));
                    if i < subject.len() {
                        out.push(subject[i]);
                    }
                    i += 1;
                }
                _ => {
                    if i < subject.len() {
                        out.push(subject[i]);
                    }
                    i += 1;
                }
            }
        }
        Ok(out)
    }

    /// Splits `subject` around every match, as the official runtime's `split()` (RE2J's
    /// `Pattern.split` with no limit) does: trailing empty parts are dropped, and a split that
    /// leaves nothing is one empty part.
    ///
    /// Matches are found as [`Self::replace_all_pieces`] finds them, except that after an empty
    /// match just before a supplementary character the search moves on one UTF-16 unit, into
    /// the middle of the pair, where the pattern sees the low half as a lone unit (measured on
    /// the official emulator, 2026-12-06, and production, 2026-12-07: `"é🔥x".split("")` has
    /// five parts). A part may then hold a half of the pair, and [`SplitPart::cut`] says so.
    pub(crate) fn split_pieces(
        &self,
        subject: &[Piece],
    ) -> Result<Vec<SplitPart>, RegexRuntimeError> {
        let mut elements: Vec<u32> = subject.iter().copied().map(element_of_piece).collect();
        let counters = MatchCounters::default();
        let mut parts: Vec<SplitPart> = Vec::new();
        let mut last = SplitPosition::at(0);
        let mut at = SplitPosition::at(0);
        while at.index <= subject.len() {
            let found = self.match_end_at(subject, &mut elements, at, &counters)?;
            let Some(end) = found else {
                at = SplitPosition::at(at.index + 1);
                continue;
            };
            parts.push(SplitPart::between(subject, last, at));
            last = end;
            at = if end != at {
                end
            } else if !at.mid && subject.get(at.index).copied().is_some_and(is_pair) {
                SplitPosition {
                    index: at.index,
                    mid: true,
                }
            } else {
                SplitPosition::at(at.index + 1)
            };
        }
        parts.push(SplitPart::between(
            subject,
            last,
            SplitPosition::at(subject.len()),
        ));
        while parts.last().is_some_and(|part| part.pieces.is_empty()) {
            parts.pop();
        }
        if parts.is_empty() {
            parts.push(SplitPart::default());
        }
        Ok(parts)
    }

    /// Where the first match that starts at `at` ends, if one does. In the middle of a pair the
    /// pattern sees the high half before it and the low half after it, as lone units.
    fn match_end_at(
        &self,
        subject: &[Piece],
        elements: &mut [u32],
        at: SplitPosition,
        counters: &MatchCounters,
    ) -> Result<Option<SplitPosition>, RegexRuntimeError> {
        if !at.mid {
            return Ok(self
                .first_match_end(elements, at.index, counters)?
                .map(SplitPosition::at));
        }
        let Some(Piece::Char(pair)) = subject.get(at.index).copied() else {
            unreachable!("only a supplementary character has a middle")
        };
        let (high, low) = surrogate_halves(pair);
        if at.index == 0 {
            // `^` matches at element 0, so the high half goes in front of the low one here.
            let mut shifted = Vec::with_capacity(elements.len() + 1);
            shifted.push(element_of_piece(Piece::Lone(high)));
            shifted.push(element_of_piece(Piece::Lone(low)));
            shifted.extend_from_slice(&elements[1..]);
            return Ok(self
                .first_match_end(&shifted, 1, counters)?
                .map(|end| SplitPosition::from_shifted_middle(0, end - 1)));
        }
        // The high half stands in for the element before, which only an assertion (`\b`,
        // `(?m)^`) reads, and the low half for the pair.
        let before = elements[at.index - 1];
        let whole = elements[at.index];
        elements[at.index - 1] = element_of_piece(Piece::Lone(high));
        elements[at.index] = element_of_piece(Piece::Lone(low));
        let found = self.first_match_end(elements, at.index, counters);
        elements[at.index - 1] = before;
        elements[at.index] = whole;
        Ok(found?.map(|end| SplitPosition::from_shifted_middle(at.index, end - at.index)))
    }

    /// The end of the first match (in priority order) that starts at `start`.
    fn first_match_end(
        &self,
        elements: &[u32],
        start: usize,
        counters: &MatchCounters,
    ) -> Result<Option<usize>, RegexRuntimeError> {
        let caps = RefCell::new(if self.groups == 0 {
            Vec::new()
        } else {
            vec![None; self.groups + 1]
        });
        let ctx = MatchContext {
            chars: elements,
            steps: &counters.steps,
            depth: &counters.depth,
            peak_depth: &counters.peak_depth,
            attempted_branch_probes: &counters.attempted_branch_probes,
            charged_branch_probes: &counters.charged_branch_probes,
            capture_slots_copied: &counters.capture_slots_copied,
            caps: &caps,
            analysis: &self.analysis,
        };
        let mut first = None;
        match_node(&self.node, &ctx, start, &mut |end| {
            first = Some(end);
            Ok(true)
        })?;
        Ok(first)
    }
}

/// One part of a `split()`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct SplitPart {
    pub(crate) pieces: Vec<Piece>,
    /// Whether the part begins or ends in the middle of a surrogate pair, so that it holds a
    /// half cut out of the pair.
    pub(crate) cut: bool,
}

impl SplitPart {
    /// The pieces from `from` to `to`, with the half of a pair where either is in its middle.
    fn between(subject: &[Piece], from: SplitPosition, to: SplitPosition) -> Self {
        if from == to {
            return Self::default();
        }
        Self {
            pieces: pieces_between(subject, from, to),
            cut: from.mid || to.mid,
        }
    }
}

/// The work counters one `split()` shares across its match attempts.
#[derive(Default)]
struct MatchCounters {
    steps: Cell<u64>,
    depth: Cell<u64>,
    peak_depth: Cell<u64>,
    attempted_branch_probes: Cell<u64>,
    charged_branch_probes: Cell<u64>,
    capture_slots_copied: Cell<u64>,
}

/// A position in a split subject: before piece `index`, or (`mid`) between the two halves of
/// the supplementary character at `index`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SplitPosition {
    index: usize,
    mid: bool,
}

impl SplitPosition {
    const fn at(index: usize) -> Self {
        Self { index, mid: false }
    }

    /// The position `consumed` elements past the middle of the pair at `index`: none leaves it
    /// in the middle, one or more consumed the low half and what follows.
    const fn from_shifted_middle(index: usize, consumed: usize) -> Self {
        if consumed == 0 {
            Self { index, mid: true }
        } else {
            Self::at(index + consumed)
        }
    }
}

fn is_pair(piece: Piece) -> bool {
    matches!(piece, Piece::Char(c) if u32::from(c) > 0xFFFF)
}

/// The high and low surrogate units of a supplementary character.
fn surrogate_halves(c: char) -> (u16, u16) {
    let mut units = [0u16; 2];
    let encoded = c.encode_utf16(&mut units);
    debug_assert_eq!(encoded.len(), 2);
    (units[0], units[1])
}

/// The pieces from `from` to `to` (not equal), with the half of a pair where either is in its
/// middle.
fn pieces_between(subject: &[Piece], from: SplitPosition, to: SplitPosition) -> Vec<Piece> {
    let mut part = Vec::new();
    let mut index = from.index;
    if from.mid {
        if let Piece::Char(pair) = subject[index] {
            part.push(Piece::Lone(surrogate_halves(pair).1));
        }
        index += 1;
    }
    part.extend_from_slice(&subject[index..to.index]);
    if to.mid {
        if let Piece::Char(pair) = subject[to.index] {
            part.push(Piece::Lone(surrogate_halves(pair).0));
        }
    }
    part
}

/// Whether a zero-width node holds at `pos`.
fn assertion_holds(node: &Node, ctx: &MatchContext<'_>, pos: usize) -> bool {
    let before = pos
        .checked_sub(1)
        .and_then(|index| ctx.chars.get(index))
        .copied();
    let after = ctx.chars.get(pos).copied();
    let newline = u32::from('\n');
    let word = |element: Option<u32>| {
        element
            .and_then(char::from_u32)
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
    };
    match node {
        Node::Start | Node::Assert(Assertion::TextStart) => before.is_none(),
        Node::End | Node::Assert(Assertion::TextEnd) => after.is_none(),
        Node::Assert(Assertion::LineStart) => before.is_none() || before == Some(newline),
        Node::Assert(Assertion::LineEnd) => after.is_none() || after == Some(newline),
        Node::Assert(Assertion::WordBoundary) => word(before) != word(after),
        Node::Assert(Assertion::NotWordBoundary) => word(before) == word(after),
        _ => unreachable!("only zero-width nodes are assertions"),
    }
}

/// A lone surrogate unit is an element above every scalar (U+10FFFF), so no escape, class
/// range or literal in a pattern can name it.
const LONE_ELEMENT_BASE: u32 = 0x11_0000;

fn element_of_piece(piece: Piece) -> u32 {
    match piece {
        Piece::Char(c) => c as u32,
        Piece::Lone(unit) => LONE_ELEMENT_BASE + u32::from(unit) - 0xD800,
    }
}

/// Rewrites RE2's quoted literals: the text between `\Q` and `\E` (or the end of the pattern)
/// stands for itself, so its punctuation is escaped one character at a time and the rest of
/// the parser never sees the quoting. A lone surrogate unit keeps its place.
fn expand_quoted_literals(
    chars: &[char],
    lone_at: &[Option<u16>],
) -> (Vec<char>, Vec<Option<u16>>) {
    let lone = |index: usize| lone_at.get(index).copied().flatten();
    let mut expanded = Vec::with_capacity(chars.len());
    let mut expanded_lone = Vec::with_capacity(chars.len());
    let mut quoting = false;
    let mut index = 0;
    while let Some(character) = chars.get(index).copied() {
        let next_index = index.saturating_add(1);
        let escape = character == '\\' && lone(index).is_none();
        let next = chars
            .get(next_index)
            .copied()
            .filter(|_| lone(next_index).is_none());
        if quoting {
            if escape && next == Some('E') {
                quoting = false;
                index = next_index.saturating_add(1);
                continue;
            }
            if lone(index).is_none() && character.is_ascii_punctuation() {
                expanded.push('\\');
                expanded_lone.push(None);
            }
        } else if escape {
            if next == Some('Q') {
                quoting = true;
                index = next_index.saturating_add(1);
                continue;
            }
            // Any other escape is copied whole, so `\\Q` stays an escaped backslash and a `Q`.
            if let Some(escaped) = chars.get(next_index).copied() {
                expanded.push(character);
                expanded_lone.push(None);
                expanded.push(escaped);
                expanded_lone.push(lone(next_index));
                index = next_index.saturating_add(1);
                continue;
            }
        }
        expanded.push(character);
        expanded_lone.push(lone(index));
        index = next_index;
    }
    (expanded, expanded_lone)
}

fn check_pattern_nesting(pattern: &str) -> Result<(), RegexError> {
    let characters: Vec<char> = pattern.chars().collect();
    let mut index = 0;
    let mut depth = 0u64;
    let mut in_class = false;
    let mut class_first = false;
    while let Some(character) = characters.get(index).copied() {
        if character == '\\' {
            if in_class {
                class_first = false;
            }
            index = index.saturating_add(2);
            continue;
        }
        if in_class {
            if let Some(member_width) = posix_class_width(&characters, index) {
                class_first = false;
                index = index.saturating_add(member_width.get());
                continue;
            }
            if character == ']' && !class_first {
                in_class = false;
            }
            class_first = false;
            index = index.saturating_add(1);
            continue;
        }
        match character {
            '[' => {
                in_class = true;
                class_first = true;
                if characters.get(index.saturating_add(1)) == Some(&'^') {
                    index = index.saturating_add(1);
                }
            }
            '(' => {
                depth = depth.saturating_add(1);
                if depth > PARSE_DEPTH_BUDGET {
                    return Err(RegexError(PATTERN_NESTING_TOO_DEEP.into()));
                }
            }
            ')' => depth = depth.saturating_sub(1),
            _ => {}
        }
        index = index.saturating_add(1);
    }
    Ok(())
}

fn posix_class_width(characters: &[char], start: usize) -> Option<std::num::NonZeroUsize> {
    if characters.get(start) != Some(&'[') {
        return None;
    }
    if characters.get(start.saturating_add(1)) != Some(&':') {
        return None;
    }
    let mut index = start.saturating_add(2);
    if characters.get(index) == Some(&'^') {
        index = index.saturating_add(1);
    }
    while characters
        .get(index)
        .is_some_and(char::is_ascii_alphanumeric)
    {
        index = index.saturating_add(1);
    }
    if characters.get(index) != Some(&':') {
        return None;
    }
    if characters.get(index.saturating_add(1)) != Some(&']') {
        return None;
    }
    index
        .saturating_add(2)
        .checked_sub(start)
        .and_then(std::num::NonZeroUsize::new)
}

/// Expands `$0` (the whole match), `$1` .. `$9` (groups) and `$$` (a literal `$`).
fn expand(
    replacement: &[Piece],
    subject: &[Piece],
    start: usize,
    end: usize,
    groups: &[Option<(usize, usize)>],
) -> Vec<Piece> {
    let slice = |lo: usize, hi: usize| subject[lo..hi].to_vec();
    let mut out = Vec::new();
    let is = |piece: Option<&Piece>, c: char| piece == Some(&Piece::Char(c));
    let digit = |piece: Option<&Piece>| match piece {
        Some(Piece::Char(d)) if d.is_ascii_digit() => Some(*d as usize - '0' as usize),
        _ => None,
    };
    let mut it = replacement.iter().peekable();
    while let Some(piece) = it.next() {
        if *piece != Piece::Char('$') {
            out.push(*piece);
            continue;
        }
        if is(it.peek().copied(), '$') {
            it.next();
            out.push(Piece::Char('$'));
        } else if digit(it.peek().copied()).is_some() {
            let mut n = 0usize;
            while let Some(d) = digit(it.peek().copied()) {
                n = n
                    .checked_mul(10)
                    .and_then(|value| value.checked_add(d))
                    .unwrap_or(usize::MAX);
                it.next();
            }
            if n == 0 {
                out.extend(slice(start, end));
            } else if let Some(Some((lo, hi))) = groups.get(n) {
                out.extend(slice(*lo, *hi));
            }
        } else {
            out.push(Piece::Char('$'));
        }
    }
    out
}

/// Everything one match attempt needs: the subject, the step budget and the capture slots.
struct MatchContext<'a> {
    chars: &'a [u32],
    steps: &'a Cell<u64>,
    depth: &'a Cell<u64>,
    peak_depth: &'a Cell<u64>,
    attempted_branch_probes: &'a Cell<u64>,
    charged_branch_probes: &'a Cell<u64>,
    capture_slots_copied: &'a Cell<u64>,
    caps: &'a RefCell<Captures>,
    analysis: &'a HashMap<usize, NodeAnalysis>,
}

type MatchResult = Result<bool, RegexRuntimeError>;

struct MatchDepthGuard<'a>(&'a Cell<u64>);

impl Drop for MatchDepthGuard<'_> {
    fn drop(&mut self) {
        self.0.set(self.0.get().saturating_sub(1));
    }
}

fn enter_match<'a>(ctx: &MatchContext<'a>) -> Result<MatchDepthGuard<'a>, RegexRuntimeError> {
    let current = ctx.depth.get().saturating_add(1);
    ctx.peak_depth.set(ctx.peak_depth.get().max(current));
    if current > DEPTH_BUDGET {
        return Err(RegexRuntimeError::DepthBudgetExceeded {
            current,
            maximum: DEPTH_BUDGET,
        });
    }
    ctx.depth.set(current);
    Ok(MatchDepthGuard(ctx.depth))
}

fn charge_step(ctx: &MatchContext<'_>) -> Result<(), RegexRuntimeError> {
    charge_steps(ctx, 1)
}

fn charge_steps(ctx: &MatchContext<'_>, amount: u64) -> Result<(), RegexRuntimeError> {
    let current = ctx.steps.get().saturating_add(amount);
    ctx.steps.set(current);
    if current > STEP_BUDGET {
        return Err(RegexRuntimeError::StepBudgetExceeded {
            current,
            maximum: STEP_BUDGET,
        });
    }
    Ok(())
}

fn capture_snapshot(ctx: &MatchContext<'_>) -> Result<Captures, RegexRuntimeError> {
    let slots = u64::try_from(ctx.caps.borrow().len()).unwrap_or(u64::MAX);
    charge_steps(ctx, slots)?;
    Ok(clone_current_captures(ctx))
}

fn record_capture_copy(ctx: &MatchContext<'_>, slots: usize) {
    let slots = u64::try_from(slots).unwrap_or(u64::MAX);
    ctx.capture_slots_copied
        .set(ctx.capture_slots_copied.get().saturating_add(slots));
}

fn clone_current_captures(ctx: &MatchContext<'_>) -> Captures {
    let captures = ctx.caps.borrow();
    record_capture_copy(ctx, captures.len());
    captures.clone()
}

fn clone_captures(ctx: &MatchContext<'_>, captures: &Captures) -> Captures {
    record_capture_copy(ctx, captures.len());
    captures.clone()
}

fn restore_captures(ctx: &MatchContext<'_>, captures: &Captures) {
    record_capture_copy(ctx, captures.len());
    ctx.caps.borrow_mut().clone_from(captures);
}

fn class_matches(negated: bool, items: &[ClassItem], c: char, flags: Flags) -> bool {
    let found = items.iter().any(|item| match item {
        ClassItem::Posix(class, yes) => class.contains_folded(c, flags.case_insensitive) == *yes,
        ClassItem::Digit(yes) => c.is_ascii_digit() == *yes,
        ClassItem::Word(yes) => AsciiClass::Word.contains_folded(c, flags.case_insensitive) == *yes,
        ClassItem::Space(yes) => matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0C') == *yes,
        // Keep the existing range / Unicode-property semantics separate. In
        // particular, neither path is restricted to ASCII by the POSIX repair.
        ClassItem::Range(lo, hi) => legacy_class_fold_hit(|c| (*lo..=*hi).contains(&c), c, flags),
        ClassItem::Named(class, yes) => {
            legacy_class_fold_hit(|c| class.contains(c) == *yes, c, flags)
        }
    });
    found != negated
}

fn legacy_class_fold_hit(hit: impl Fn(char) -> bool, c: char, flags: Flags) -> bool {
    hit(c) || (flags.case_insensitive && (c.to_lowercase().any(&hit) || c.to_uppercase().any(hit)))
}

fn chars_equal(a: char, b: char, flags: Flags) -> bool {
    a == b
        || (flags.case_insensitive
            && a.to_lowercase().eq(b.to_lowercase())
            && a.to_lowercase().count() == b.to_lowercase().count())
}

/// `element` as a scalar, or `None` for a lone surrogate unit.
fn scalar_of(element: u32) -> Option<char> {
    char::from_u32(element)
}

/// A lone unit is in no class range, literal or property; only a complement item (`\D`,
/// `[:^alpha:]`, `\P{L}`) and a negated class take it.
fn lone_class_matches(negated: bool, items: &[ClassItem]) -> bool {
    let found = items.iter().any(|item| {
        matches!(
            item,
            ClassItem::Posix(_, false)
                | ClassItem::Digit(false)
                | ClassItem::Word(false)
                | ClassItem::Space(false)
                | ClassItem::Named(_, false)
        )
    });
    found != negated
}

fn element_is_char(actual: u32, expected: char, flags: Flags) -> bool {
    scalar_of(actual).is_some_and(|actual| chars_equal(actual, expected, flags))
}

fn element_is_lone_unit(actual: u32, expected: u16) -> bool {
    actual == LONE_ELEMENT_BASE + u32::from(expected) - 0xD800
}

fn element_is_any(actual: u32, flags: Flags) -> bool {
    flags.dot_all || actual != u32::from('\n')
}

fn element_in_class(actual: u32, negated: bool, items: &[ClassItem], flags: Flags) -> bool {
    match scalar_of(actual) {
        Some(c) => class_matches(negated, items, c, flags),
        None => lone_class_matches(negated, items),
    }
}

fn atomic_end(node: &Node, ctx: &MatchContext<'_>, pos: usize) -> Option<usize> {
    let actual = *ctx.chars.get(pos)?;
    leaf_node_matches(node, actual, Flags::default()).then_some(pos + 1)
}

/// Whether a leaf node matches one subject element under `flags`; no other node does.
fn leaf_node_matches(node: &Node, actual: u32, flags: Flags) -> bool {
    match node {
        Node::Char(expected) => element_is_char(actual, *expected, flags),
        Node::LoneUnit(expected) => element_is_lone_unit(actual, *expected),
        Node::Any => element_is_any(actual, flags),
        Node::Class { negated, items } => element_in_class(actual, *negated, items, flags),
        Node::Flagged(flags, leaf) => leaf_node_matches(leaf, actual, *flags),
        _ => false,
    }
}

fn atomic_leaf_matches(leaf: &AtomicLeaf, ctx: &MatchContext<'_>, pos: usize) -> bool {
    let Some(actual) = ctx.chars.get(pos).copied() else {
        return false;
    };
    atomic_leaf_matches_element(leaf, actual, Flags::default())
}

fn atomic_leaf_matches_element(leaf: &AtomicLeaf, actual: u32, flags: Flags) -> bool {
    match leaf {
        AtomicLeaf::Char(expected) => element_is_char(actual, *expected, flags),
        AtomicLeaf::LoneUnit(expected) => element_is_lone_unit(actual, *expected),
        AtomicLeaf::Any => element_is_any(actual, flags),
        AtomicLeaf::Class { negated, items } => element_in_class(actual, *negated, items, flags),
        AtomicLeaf::Flagged(flags, leaf) => atomic_leaf_matches_element(leaf, actual, *flags),
    }
}

fn is_precomputed_deterministic(node: &Node, ctx: &MatchContext<'_>) -> bool {
    ctx.analysis
        .get(&node_key(node))
        .is_some_and(|analysis| analysis.deterministic)
}

enum DeterministicTask<'a> {
    Match(&'a Node),
    CloseGroup { index: usize, start: usize },
}

fn deterministic_end(
    node: &Node,
    ctx: &MatchContext<'_>,
    pos: usize,
) -> Result<Option<usize>, RegexRuntimeError> {
    let original_captures = clone_current_captures(ctx);
    let mut end = pos;
    let mut pending = vec![DeterministicTask::Match(node)];
    while let Some(task) = pending.pop() {
        match task {
            DeterministicTask::Match(node) => {
                charge_step(ctx)?;
                match node {
                    Node::Char(_)
                    | Node::LoneUnit(_)
                    | Node::Any
                    | Node::Class { .. }
                    | Node::Flagged(..) => {
                        let Some(next) = atomic_end(node, ctx, end) else {
                            *ctx.caps.borrow_mut() = original_captures;
                            return Ok(None);
                        };
                        end = next;
                    }
                    Node::Start | Node::End | Node::Assert(_)
                        if assertion_holds(node, ctx, end) => {}
                    Node::Start | Node::End | Node::Assert(_) => {
                        *ctx.caps.borrow_mut() = original_captures;
                        return Ok(None);
                    }
                    Node::Group(index, inner) => {
                        if let Some(index) = index {
                            pending.push(DeterministicTask::CloseGroup {
                                index: *index,
                                start: end,
                            });
                        }
                        pending.push(DeterministicTask::Match(inner));
                    }
                    Node::Seq(items) => {
                        pending.extend(items.iter().rev().map(DeterministicTask::Match));
                    }
                    Node::Alt(branches) => {
                        let mut selected = None;
                        for branch in branches {
                            ctx.attempted_branch_probes
                                .set(ctx.attempted_branch_probes.get().saturating_add(1));
                            let previous_steps = ctx.steps.get();
                            let charge = charge_step(ctx);
                            if ctx.steps.get() > previous_steps {
                                ctx.charged_branch_probes
                                    .set(ctx.charged_branch_probes.get().saturating_add(1));
                            }
                            charge?;
                            let leaf = ctx
                                .analysis
                                .get(&node_key(branch))
                                .and_then(|analysis| analysis.single_leaf.as_ref());
                            if leaf.is_some_and(|leaf| atomic_leaf_matches(leaf, ctx, end)) {
                                selected = Some(branch);
                                break;
                            }
                        }
                        let Some(selected) = selected else {
                            *ctx.caps.borrow_mut() = original_captures;
                            return Ok(None);
                        };
                        pending.push(DeterministicTask::Match(selected));
                    }
                    Node::Repeat { .. } => {
                        unreachable!("deterministic nodes contain no repeats")
                    }
                }
            }
            DeterministicTask::CloseGroup { index, start } => {
                if let Some(slot) = ctx.caps.borrow_mut().get_mut(index) {
                    *slot = Some((start, end));
                }
            }
        }
    }
    Ok(Some(end))
}

/// Backtracking matcher in continuation-passing style: `k(end)` is called for every way
/// `node` can match starting at `pos`; returns `true` as soon as `k` accepts.
fn match_node(
    node: &Node,
    ctx: &MatchContext,
    pos: usize,
    k: &mut dyn FnMut(usize) -> MatchResult,
) -> MatchResult {
    let _depth = enter_match(ctx)?;
    if is_precomputed_deterministic(node, ctx) {
        let original_captures = clone_current_captures(ctx);
        let end = match deterministic_end(node, ctx, pos) {
            Ok(Some(end)) => end,
            Ok(None) => return Ok(false),
            Err(error) => {
                *ctx.caps.borrow_mut() = original_captures;
                return Err(error);
            }
        };
        let result = k(end);
        if !matches!(result, Ok(true)) {
            *ctx.caps.borrow_mut() = original_captures;
        }
        return result;
    }
    charge_step(ctx)?;
    match node {
        Node::Char(_)
        | Node::LoneUnit(_)
        | Node::Any
        | Node::Class { .. }
        | Node::Flagged(..)
        | Node::Start
        | Node::End
        | Node::Assert(_) => {
            unreachable!("deterministic nodes return before recursive matching")
        }
        Node::Group(None, inner) => match_node(inner, ctx, pos, k),
        Node::Group(Some(index), inner) => {
            let index = *index;
            match_node(inner, ctx, pos, &mut |end| {
                let previous = ctx.caps.borrow().get(index).copied().flatten();
                if let Some(slot) = ctx.caps.borrow_mut().get_mut(index) {
                    *slot = Some((pos, end));
                }
                match k(end) {
                    Ok(true) => return Ok(true),
                    Ok(false) => {}
                    Err(error) => return Err(error),
                }
                if let Some(slot) = ctx.caps.borrow_mut().get_mut(index) {
                    *slot = previous;
                }
                Ok(false)
            })
        }
        Node::Alt(branches) => {
            for branch in branches {
                if match_node(branch, ctx, pos, k)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        Node::Seq(items) => match_seq(items, ctx, pos, k),
        Node::Repeat {
            node,
            min,
            max,
            greedy,
        } => match_repeat(node, *min, *max, *greedy, ctx, pos, 0, k),
    }
}

fn match_seq(
    items: &[Node],
    ctx: &MatchContext,
    pos: usize,
    k: &mut dyn FnMut(usize) -> MatchResult,
) -> MatchResult {
    let _depth = enter_match(ctx)?;
    let original_captures = clone_current_captures(ctx);
    let mut remaining = items;
    let mut end = pos;
    while let Some((first, rest)) = remaining.split_first() {
        if !is_precomputed_deterministic(first, ctx) {
            break;
        }
        let next = match deterministic_end(first, ctx, end) {
            Ok(Some(next)) => next,
            Ok(None) => {
                *ctx.caps.borrow_mut() = original_captures;
                return Ok(false);
            }
            Err(error) => {
                *ctx.caps.borrow_mut() = original_captures;
                return Err(error);
            }
        };
        end = next;
        remaining = rest;
    }
    let result = match remaining.split_first() {
        None => k(end),
        Some((first, rest)) => {
            match_node(first, ctx, end, &mut |next| match_seq(rest, ctx, next, k))
        }
    };
    if !matches!(result, Ok(true)) {
        *ctx.caps.borrow_mut() = original_captures;
    }
    result
}

#[allow(clippy::too_many_arguments)]
fn match_repeat(
    node: &Node,
    min: usize,
    max: Option<usize>,
    greedy: bool,
    ctx: &MatchContext,
    pos: usize,
    count: usize,
    k: &mut dyn FnMut(usize) -> MatchResult,
) -> MatchResult {
    let _depth = enter_match(ctx)?;
    if is_precomputed_deterministic(node, ctx) {
        charge_step(ctx)?;
        return match_deterministic_repeat(node, min, max, greedy, ctx, pos, count, k);
    }
    match_backtracking_repeat(node, min, max, greedy, ctx, pos, count, k)
}

enum RepeatTask {
    Explore {
        pos: usize,
        count: usize,
        captures: Captures,
    },
    Stop {
        pos: usize,
        captures: Captures,
    },
}

/// The ends one more iteration of `node` can reach from `pos`. An empty iteration is a
/// candidate only while the count is below the minimum (`allow_empty`), as in RE2 and
/// ECMAScript: `(.*){2}` matches one character. Above the minimum it adds nothing, and
/// leaving it out keeps the loop finite.
fn repeat_candidates(
    node: &Node,
    ctx: &MatchContext<'_>,
    pos: usize,
    allow_empty: bool,
) -> Result<Vec<(usize, Captures)>, RegexRuntimeError> {
    let original_captures = clone_current_captures(ctx);
    let mut candidates = Vec::new();
    let result = match_node(node, ctx, pos, &mut |end| {
        if end > pos || allow_empty {
            candidates.push((end, capture_snapshot(ctx)?));
        }
        Ok(false)
    });
    *ctx.caps.borrow_mut() = original_captures;
    result?;
    Ok(candidates)
}

#[allow(clippy::too_many_arguments)]
fn match_backtracking_repeat(
    node: &Node,
    min: usize,
    max: Option<usize>,
    greedy: bool,
    ctx: &MatchContext<'_>,
    pos: usize,
    count: usize,
    k: &mut dyn FnMut(usize) -> MatchResult,
) -> MatchResult {
    let original_captures = clone_current_captures(ctx);
    let mut tasks = vec![RepeatTask::Explore {
        pos,
        count,
        captures: clone_captures(ctx, &original_captures),
    }];

    while let Some(task) = tasks.pop() {
        match task {
            RepeatTask::Stop { pos, captures } => {
                *ctx.caps.borrow_mut() = captures;
                match k(pos) {
                    Ok(true) => return Ok(true),
                    Ok(false) => {}
                    Err(error) => {
                        *ctx.caps.borrow_mut() = original_captures;
                        return Err(error);
                    }
                }
            }
            RepeatTask::Explore {
                pos,
                count,
                captures,
            } => {
                restore_captures(ctx, &captures);
                if let Err(error) = charge_step(ctx) {
                    *ctx.caps.borrow_mut() = original_captures;
                    return Err(error);
                }
                let can_stop = count >= min;
                let can_more = max.is_none_or(|maximum| count < maximum);

                if !greedy && can_stop {
                    match k(pos) {
                        Ok(true) => return Ok(true),
                        Ok(false) => restore_captures(ctx, &captures),
                        Err(error) => {
                            *ctx.caps.borrow_mut() = original_captures;
                            return Err(error);
                        }
                    }
                }

                if greedy && can_stop {
                    tasks.push(RepeatTask::Stop {
                        pos,
                        captures: clone_captures(ctx, &captures),
                    });
                }
                if !can_more {
                    continue;
                }

                let candidates = match repeat_candidates(node, ctx, pos, count < min) {
                    Ok(candidates) => candidates,
                    Err(error) => {
                        *ctx.caps.borrow_mut() = original_captures;
                        return Err(error);
                    }
                };
                tasks.extend(candidates.into_iter().rev().map(|(end, captures)| {
                    RepeatTask::Explore {
                        pos: end,
                        count: count + 1,
                        captures,
                    }
                }));
            }
        }
    }

    *ctx.caps.borrow_mut() = original_captures;
    Ok(false)
}

#[allow(clippy::too_many_arguments)]
fn match_deterministic_repeat(
    node: &Node,
    min: usize,
    max: Option<usize>,
    greedy: bool,
    ctx: &MatchContext,
    pos: usize,
    count: usize,
    k: &mut dyn FnMut(usize) -> MatchResult,
) -> MatchResult {
    let original_captures = clone_current_captures(ctx);
    if !greedy {
        let mut end = pos;
        let mut current_count = count;
        loop {
            let candidate_captures = clone_current_captures(ctx);
            if current_count >= min {
                match k(end) {
                    Ok(true) => return Ok(true),
                    Ok(false) => *ctx.caps.borrow_mut() = candidate_captures,
                    Err(error) => return Err(error),
                }
            }
            if max.is_some_and(|maximum| current_count >= maximum) {
                break;
            }
            let Some(next) = deterministic_end(node, ctx, end)? else {
                break;
            };
            if next <= end {
                // An empty iteration repeats as often as the minimum still needs.
                if current_count < min {
                    current_count = min;
                    continue;
                }
                break;
            }
            end = next;
            current_count += 1;
        }
        *ctx.caps.borrow_mut() = original_captures;
        return Ok(false);
    }

    let mut candidates = vec![(pos, clone_captures(ctx, &original_captures))];
    // Whether the last candidate ends in an empty iteration, which repeats as often as the
    // minimum still needs.
    let mut empty_tail = false;
    while max.is_none_or(|maximum| count + candidates.len() - 1 < maximum) {
        let current = candidates.last().map_or(pos, |(end, _)| *end);
        let Some(end) = deterministic_end(node, ctx, current)? else {
            break;
        };
        if end <= current {
            empty_tail = true;
            break;
        }
        candidates.push((end, capture_snapshot(ctx)?));
    }
    let last = candidates.len() - 1;
    for (added, (end, captures)) in candidates.into_iter().enumerate().rev() {
        if count + added < min && !(empty_tail && added == last) {
            continue;
        }
        *ctx.caps.borrow_mut() = captures;
        if k(end)? {
            return Ok(true);
        }
    }
    *ctx.caps.borrow_mut() = original_captures;
    Ok(false)
}

#[cfg(test)]
mod preflight_tests {
    use std::num::NonZeroUsize;

    use super::posix_class_width;

    fn chars(pattern: &str) -> Vec<char> {
        pattern.chars().collect()
    }

    #[test]
    fn posix_class_member_end_accepts_complete_members() {
        assert_eq!(
            posix_class_width(&chars("[:alpha:]"), 0),
            NonZeroUsize::new(9)
        );
        assert_eq!(
            posix_class_width(&chars("[:^alpha:]"), 0),
            NonZeroUsize::new(10)
        );
    }

    #[test]
    fn posix_class_member_end_rejects_invalid_prefixes() {
        assert_eq!(posix_class_width(&chars("x:alpha:]"), 0), None);
        assert_eq!(posix_class_width(&chars("[xalpha:]"), 0), None);
    }

    #[test]
    fn posix_class_member_end_rejects_invalid_closures() {
        assert_eq!(posix_class_width(&chars("[:alpha:x"), 0), None);
        assert_eq!(posix_class_width(&chars("[:alpha-]"), 0), None);
    }
}
