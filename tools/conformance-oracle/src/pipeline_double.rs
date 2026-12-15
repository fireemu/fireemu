// Copied from fireemu 4faa7f665, fireemu-core-firestore/src/pipeline_exec/scalar.rs.
fn java_double(d: f64) -> Option<String> {
    if !d.is_finite() {
        return None;
    }
    if d == 0.0 {
        return Some(if d.is_sign_negative() { "-0.0" } else { "0.0" }.to_owned());
    }
    let magnitude = d.abs();
    let (mut digits, mut exponent) = shortest_java_digits(magnitude);
    if digits.len() == 1 {
        (digits, exponent) = nearest_two_digits(magnitude);
    }
    let sign = if d.is_sign_negative() { "-" } else { "" };
    if (1e-3..1e7).contains(&magnitude) {
        if exponent >= 0 {
            let point = usize::try_from(exponent).unwrap_or(0) + 1;
            let whole = format!("{:0<point$}", &digits[..digits.len().min(point)]);
            let fraction = if digits.len() > point {
                &digits[point..]
            } else {
                "0"
            };
            Some(format!("{sign}{whole}.{fraction}"))
        } else {
            let zeros = usize::try_from(-exponent - 1).unwrap_or(0);
            Some(format!("{sign}0.{}{digits}", "0".repeat(zeros)))
        }
    } else {
        let fraction = if digits.len() > 1 { &digits[1..] } else { "0" };
        Some(format!("{sign}{}.{fraction}E{exponent}", &digits[..1]))
    }
}

/// Shortest significant digits and decimal exponent for a positive finite double, breaking exact
/// midpoint ties to the even last digit (Java `Double.toString` since JDK 19).
///
/// Rust's `{:e}` picks the upper candidate on an exact tie; when its last digit is odd, we check
/// with exact integer arithmetic whether `magnitude` is the exact midpoint between `d - 1` and
/// `d` at scale `10^k`, and if so take the even `d - 1`.
fn shortest_java_digits(magnitude: f64) -> (String, i32) {
    let text = format!("{magnitude:e}");
    let (mantissa, exp_str) = text.split_once('e').unwrap_or((&text, "0"));
    let exponent: i32 = exp_str.parse().unwrap_or(0);
    let raw: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    let digits = raw.trim_end_matches('0');
    if let Some(last) = digits.as_bytes().last().copied() {
        if matches!(last, b'1' | b'3' | b'5' | b'7' | b'9') {
            if let Ok(upper_d) = digits.parse::<u128>() {
                if upper_d > 1 {
                    let lower_d = upper_d - 1;
                    let scale = exponent - i32::try_from(digits.len() - 1).unwrap_or(0);
                    if is_exact_decimal_midpoint(magnitude, lower_d, scale)
                        && format!("{lower_d}e{scale}").parse::<f64>() == Ok(magnitude)
                    {
                        let even = lower_d.to_string();
                        return (even.trim_end_matches('0').to_owned(), exponent);
                    }
                }
            }
        }
    }
    (digits.to_owned(), exponent)
}

/// Whether positive finite `magnitude` equals `(lower_d + 0.5) * 10^scale` exactly.
fn is_exact_decimal_midpoint(magnitude: f64, lower_d: u128, scale: i32) -> bool {
    let bits = magnitude.to_bits();
    let raw_exp = ((bits >> 52) & 0x7ff) as i32;
    let (mut m, mut e): (u128, i32) = if raw_exp == 0 {
        (u128::from(bits & ((1u64 << 52) - 1)), 1 - 1023 - 52)
    } else {
        (
            u128::from((1u64 << 52) | (bits & ((1u64 << 52) - 1))),
            raw_exp - 1023 - 52,
        )
    };
    let tz = m.trailing_zeros();
    m >>= tz;
    e += i32::try_from(tz).unwrap_or(0);
    if e != scale - 1 {
        return false;
    }
    let Some(target) = lower_d.checked_mul(2).and_then(|v| v.checked_add(1)) else {
        return false;
    };
    if scale >= 0 {
        u32::try_from(scale)
            .ok()
            .and_then(|p| 5u128.checked_pow(p))
            .and_then(|f| target.checked_mul(f))
            == Some(m)
    } else {
        u32::try_from(-scale)
            .ok()
            .and_then(|p| 5u128.checked_pow(p))
            .and_then(|f| m.checked_mul(f))
            == Some(target)
    }
}

/// Nearest two-digit decimal when one digit reads back to `magnitude` (`4.9E-324`, `9.9E-324`).
fn nearest_two_digits(magnitude: f64) -> (String, i32) {
    let two = format!("{magnitude:.1e}");
    let (mantissa, exponent) = two.split_once('e').unwrap_or((&two, "0"));
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    (
        digits.trim_end_matches('0').to_owned(),
        exponent.parse().unwrap_or(0),
    )
}

fn main() {
    for line in std::io::stdin().lines() {
        let bits = u64::from_str_radix(&line.unwrap(), 16).unwrap();
        println!("{}", java_double(f64::from_bits(bits)).unwrap());
    }
}
