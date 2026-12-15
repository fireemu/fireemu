/// One `Range` request as production answered it: a single `bytes=` range.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum RangeOutcome {
    /// No usable `Range` header: the whole file answers.
    Whole,
    /// A satisfiable range, inclusive of both ends.
    Partial { start: u64, end: u64 },
    /// A single range that starts past the end (or an empty file).
    Unsatisfiable,
}

/// `v01.range` (`bytes=0-3` -> `206`, `bytes 0-3/17`) and `v01.range-suffix` (`bytes=-3` -> `bytes 14-16/17`).
/// More than one range, or anything else that is not `bytes=`, is answered whole (production
/// recordings have no multi-range case; this is the RFC 9110 permission to ignore the header).
pub(super) fn range(header: Option<&str>, length: u64) -> RangeOutcome {
    let Some(spec) = header.and_then(|value| value.trim().strip_prefix("bytes=")) else {
        return RangeOutcome::Whole;
    };
    if spec.contains(',') {
        return RangeOutcome::Whole;
    }
    let Some((first, last)) = spec.split_once('-') else {
        return RangeOutcome::Whole;
    };
    let (first, last) = (first.trim(), last.trim());
    // digits only (`parse` refuses the empty text and accepts no sign once this holds)
    let number = |text: &str| -> Option<u64> {
        text.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| text.parse().ok())
            .flatten()
    };
    if first.is_empty() {
        // suffix: the last N bytes
        let Some(suffix) = number(last) else {
            return RangeOutcome::Whole;
        };
        if suffix == 0 || length == 0 {
            return RangeOutcome::Unsatisfiable;
        }
        return RangeOutcome::Partial {
            start: length.saturating_sub(suffix),
            end: length - 1,
        };
    }
    let Some(start) = number(first) else {
        return RangeOutcome::Whole;
    };
    let end = if last.is_empty() {
        None
    } else {
        match number(last) {
            Some(end) => Some(end),
            None => return RangeOutcome::Whole,
        }
    };
    if end.is_some_and(|end| end < start) {
        return RangeOutcome::Whole;
    }
    if start >= length {
        return RangeOutcome::Unsatisfiable;
    }
    RangeOutcome::Partial {
        start,
        end: end.map_or(length - 1, |end| end.min(length - 1)),
    }
}
