//! Deterministic validators used to confirm candidate matches and suppress false positives.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

pub const PUBLIC_TEST_CARD_NUMBERS: &[&str] = &[
    "4242424242424242",
    "4111111111111111",
    "4000056655665556",
    "5555555555554444",
    "5105105105105100",
    "2223003122003222",
    "378282246310005",
    "371449635398431",
    "6011111111111117",
    "3566002020360505",
];

#[must_use]
pub fn digits_only(s: &str) -> Vec<u8> {
    s.bytes()
        .filter(u8::is_ascii_digit)
        .map(|b| b - b'0')
        .collect()
}

#[must_use]
pub fn luhn_valid(digits: &[u8]) -> bool {
    if digits.len() < 12 {
        return false;
    }
    let mut sum = 0u32;
    for (i, &d) in digits.iter().rev().enumerate() {
        let mut v = u32::from(d);
        if i % 2 == 1 {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    sum.is_multiple_of(10)
}

fn prefix_value(digits: &[u8], n: usize) -> u32 {
    digits
        .iter()
        .take(n)
        .fold(0u32, |acc, &d| acc * 10 + u32::from(d))
}

/// Checks issuer identification number (IIN/BIN) ranges and lengths for major networks,
/// including Uzcard (8600), Humo (9860) and Mir (2200-2204).
#[must_use]
pub fn card_iin_known(digits: &[u8]) -> bool {
    let len = digits.len();
    let p2 = prefix_value(digits, 2);
    let p3 = prefix_value(digits, 3);
    let p4 = prefix_value(digits, 4);
    match digits.first() {
        Some(4) => matches!(len, 13 | 16 | 19),
        Some(5) => (51..=55).contains(&p2) && len == 16,
        Some(2) => {
            ((2221..=2720).contains(&p4) && len == 16)
                || ((2200..=2204).contains(&p4) && (16..=19).contains(&len))
        }
        Some(3) => {
            ((p2 == 34 || p2 == 37) && len == 15)
                || (p2 == 35 && (16..=19).contains(&len))
                || ((p2 == 30 || p2 == 36 || p2 == 38) && (14..=19).contains(&len))
        }
        Some(6) => {
            (p4 == 6011 || p2 == 65 || (644..=649).contains(&p3) || p2 == 62)
                && (16..=19).contains(&len)
        }
        Some(8) => p4 == 8600 && len == 16,
        Some(9) => p4 == 9860 && len == 16,
        _ => false,
    }
}

#[must_use]
pub fn is_public_test_card(digits: &[u8]) -> bool {
    let s: String = digits.iter().map(|d| char::from(b'0' + d)).collect();
    PUBLIC_TEST_CARD_NUMBERS.contains(&s.as_str())
}

/// ISO 13616 IBAN validation (MOD 97-10).
#[must_use]
pub fn iban_valid(raw: &str) -> bool {
    let s: String = raw
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_uppercase();
    let b = s.as_bytes();
    if !(15..=34).contains(&b.len()) || !b.iter().all(u8::is_ascii_alphanumeric) {
        return false;
    }
    let (Some(c0), Some(c1), Some(c2), Some(c3)) = (b.first(), b.get(1), b.get(2), b.get(3)) else {
        return false;
    };
    if !(c0.is_ascii_uppercase()
        && c1.is_ascii_uppercase()
        && c2.is_ascii_digit()
        && c3.is_ascii_digit())
    {
        return false;
    }
    let mut rem: u32 = 0;
    for &c in b.iter().skip(4).chain(b.iter().take(4)) {
        if c.is_ascii_digit() {
            rem = (rem * 10 + u32::from(c - b'0')) % 97;
        } else {
            rem = (rem * 100 + u32::from(c - b'A') + 10) % 97;
        }
    }
    rem == 1
}

/// Uzbekistan PINFL / JShShIR: 14 digits, gender-century digit 1..6, calendar-plausible
/// DDMMYY, and an ICAO 9303 style check digit with repeating weights 7-3-1 (mod 10).
#[must_use]
pub fn pinfl_valid(s: &str) -> bool {
    let d = digits_only(s);
    if d.len() != 14 || s.trim().len() != 14 {
        return false;
    }
    let (Some(&g), Some(&d1), Some(&d2), Some(&m1), Some(&m2), Some(&check)) =
        (d.first(), d.get(1), d.get(2), d.get(3), d.get(4), d.get(13))
    else {
        return false;
    };
    if !(1..=6).contains(&g) {
        return false;
    }
    let day = d1 * 10 + d2;
    let month = m1 * 10 + m2;
    if !(1..=31).contains(&day) || !(1..=12).contains(&month) {
        return false;
    }
    let weights = [7u32, 3, 1];
    let sum: u32 = d
        .iter()
        .take(13)
        .enumerate()
        .map(|(i, &x)| u32::from(x) * weights[i % 3])
        .sum();
    sum % 10 == u32::from(check)
}

/// Russian SNILS checksum (weights 9..1, mod 101 rules).
#[must_use]
pub fn snils_valid(digits: &[u8]) -> bool {
    if digits.len() != 11 {
        return false;
    }
    let base = prefix_value(digits, 9);
    if base <= 1_001_998 {
        return false;
    }
    let sum: u32 = digits
        .iter()
        .take(9)
        .enumerate()
        .map(|(i, &x)| u32::from(x) * (9 - u32::try_from(i).unwrap_or(0)))
        .sum();
    let expected = match sum {
        s if s < 100 => s,
        100 | 101 => 0,
        s => {
            let r = s % 101;
            if r == 100 { 0 } else { r }
        }
    };
    let actual = u32::from(digits.get(9).copied().unwrap_or(0)) * 10
        + u32::from(digits.get(10).copied().unwrap_or(0));
    expected == actual
}

fn weighted_mod11(digits: &[u8], weights: &[u32]) -> u32 {
    let sum: u32 = digits
        .iter()
        .zip(weights)
        .map(|(&d, &w)| u32::from(d) * w)
        .sum();
    (sum % 11) % 10
}

/// Russian INN checksum for 10-digit (legal entity) and 12-digit (individual) numbers.
#[must_use]
pub fn inn_valid(digits: &[u8]) -> bool {
    match digits.len() {
        10 => {
            let c = weighted_mod11(digits, &[2, 4, 10, 3, 5, 9, 4, 6, 8]);
            digits.get(9).is_some_and(|&d| u32::from(d) == c)
        }
        12 => {
            let c1 = weighted_mod11(digits, &[7, 2, 4, 10, 3, 5, 9, 4, 6, 8]);
            let c2 = weighted_mod11(digits, &[3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8]);
            digits.get(10).is_some_and(|&d| u32::from(d) == c1)
                && digits.get(11).is_some_and(|&d| u32::from(d) == c2)
        }
        _ => false,
    }
}

/// US SSN structural plausibility (rejects 000/666/9xx areas, 00 groups, 0000 serials).
#[must_use]
pub fn ssn_plausible(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    let [area, group, serial] = parts.as_slice() else {
        return false;
    };
    if area.len() != 3 || group.len() != 2 || serial.len() != 4 {
        return false;
    }
    let (Ok(a), Ok(g), Ok(sn)) = (
        area.parse::<u32>(),
        group.parse::<u32>(),
        serial.parse::<u32>(),
    ) else {
        return false;
    };
    a != 0 && a != 666 && a < 900 && g != 0 && sn != 0
}

/// Verifies that the first JWT segment decodes to a JSON object declaring `alg` or `typ`.
#[must_use]
pub fn jwt_header_valid(token: &str) -> bool {
    let Some(header) = token.split('.').next() else {
        return false;
    };
    let Ok(raw) = URL_SAFE_NO_PAD.decode(header.trim_end_matches('=')) else {
        return false;
    };
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&raw) else {
        return false;
    };
    value.get("alg").is_some() || value.get("typ").is_some()
}

/// Basic auth payload must decode to `user:password` UTF-8.
#[must_use]
pub fn basic_auth_valid(b64: &str) -> bool {
    STANDARD
        .decode(b64)
        .ok()
        .and_then(|raw| String::from_utf8(raw).ok())
        .is_some_and(|s| s.len() >= 3 && s.contains(':') && !s.starts_with(':'))
}

#[must_use]
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for b in s.bytes() {
        counts[usize::from(b)] += 1;
    }
    let len = f64::from(u32::try_from(s.len()).unwrap_or(u32::MAX));
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = f64::from(c) / len;
            -p * p.log2()
        })
        .sum()
}

const EXCLUDED_EMAIL_SUFFIXES: &[&str] = &[
    "example.com",
    "example.org",
    "example.net",
    ".example",
    ".test",
    ".invalid",
    ".localhost",
    ".local",
];
const ASSET_TLDS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "svg", "webp", "js", "css", "ico", "map", "woff", "woff2",
];

#[must_use]
pub fn email_reportable(email: &str) -> bool {
    let Some((_, domain)) = email.rsplit_once('@') else {
        return false;
    };
    let d = domain.to_ascii_lowercase();
    if EXCLUDED_EMAIL_SUFFIXES
        .iter()
        .any(|suffix| d == suffix.trim_start_matches('.') || d.ends_with(suffix))
    {
        return false;
    }
    let tld = d.rsplit('.').next().unwrap_or_default();
    !ASSET_TLDS.contains(&tld)
}

/// Recognises placeholders and already-sanitized values so they are never reported.
#[must_use]
pub fn is_placeholder(value: &str) -> bool {
    let t = value.trim().trim_matches(|c| c == '"' || c == '\'');
    if t.chars().count() < 3 {
        return true;
    }
    let l = t.to_ascii_lowercase();
    if l.contains("[redacted") || l.contains("[hash:sha256:") {
        return true;
    }
    if t.chars()
        .all(|c| matches!(c, '*' | 'x' | 'X' | '.' | '-' | '#' | '•' | '_'))
    {
        return true;
    }
    if (t.starts_with('<') && t.ends_with('>'))
        || (t.starts_with("${") && t.ends_with('}'))
        || (t.starts_with("{{") && t.ends_with("}}"))
        || (t.len() > 2 && t.starts_with('%') && t.ends_with('%'))
    {
        return true;
    }
    matches!(
        l.as_str(),
        "null"
            | "none"
            | "nil"
            | "undefined"
            | "true"
            | "false"
            | "changeme"
            | "change_me"
            | "placeholder"
            | "redacted"
            | "password"
            | "secret"
            | "token"
            | "n/a"
            | "empty"
            | "string"
            | "value"
            | "dummy"
            | "sample"
    ) || l.starts_with("your_")
        || l.starts_with("your-")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_luhn_check(prefix: &str) -> String {
        for check in 0..10u8 {
            let candidate = format!("{prefix}{check}");
            if luhn_valid(&digits_only(&candidate)) {
                return candidate;
            }
        }
        unreachable!("a Luhn check digit always exists")
    }

    #[test]
    fn luhn_and_iin_validation() {
        let card = with_luhn_check("453201511283036");
        let d = digits_only(&card);
        assert!(luhn_valid(&d));
        assert!(card_iin_known(&d));
        assert!(!luhn_valid(&digits_only("4532015112830367")) || card.ends_with('7'));
        assert!(is_public_test_card(&digits_only("4242 4242 4242 4242")));
        let uzcard = with_luhn_check("860012345678901");
        assert!(card_iin_known(&digits_only(&uzcard)));
    }

    #[test]
    fn iban_mod97() {
        assert!(iban_valid("DE89 3704 0044 0532 0130 00"));
        assert!(iban_valid("GB82WEST12345698765432"));
        assert!(!iban_valid("DE89370400440532013001"));
    }

    #[test]
    fn pinfl_checksum() {
        let base = "3010180005001";
        let weights = [7u32, 3, 1];
        let sum: u32 = digits_only(base)
            .iter()
            .enumerate()
            .map(|(i, &x)| u32::from(x) * weights[i % 3])
            .sum();
        let full = format!("{base}{}", sum % 10);
        assert!(pinfl_valid(&full));
        let wrong = format!("{base}{}", (sum + 1) % 10);
        assert!(!pinfl_valid(&wrong));
        assert!(!pinfl_valid("70101800050015"));
    }

    #[test]
    fn snils_and_inn() {
        assert!(snils_valid(&digits_only("112-233-445 95")));
        assert!(!snils_valid(&digits_only("112-233-445 96")));
        assert!(inn_valid(&digits_only("7707083893")));
        assert!(!inn_valid(&digits_only("7707083894")));
        assert!(inn_valid(&digits_only("500100732259")));
    }

    #[test]
    fn ssn_and_jwt_and_basic() {
        assert!(ssn_plausible("123-45-6789"));
        assert!(!ssn_plausible("666-45-6789"));
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        assert!(jwt_header_valid(&format!("{header}.eyJzdWIiOiIxIn0.c2ln")));
        assert!(!jwt_header_valid("eyJub3RqdXN0.eyJ4.sig"));
        assert!(basic_auth_valid(&STANDARD.encode("qa-user:s3cret")));
        assert!(!basic_auth_valid(&STANDARD.encode("nocolon")));
    }

    #[test]
    fn placeholders_and_emails() {
        assert!(is_placeholder("[REDACTED]"));
        assert!(is_placeholder("${API_TOKEN}"));
        assert!(is_placeholder("********"));
        assert!(!is_placeholder("Hunter2!Secret"));
        assert!(email_reportable("alice@gmail.com"));
        assert!(!email_reportable("qa@example.com"));
        assert!(!email_reportable("logo@2x.png"));
        assert!(shannon_entropy("aaaaaaaa") < 1.0);
        assert!(shannon_entropy("aZ3$kP9!qL2@xW7#") > 3.5);
    }
}
