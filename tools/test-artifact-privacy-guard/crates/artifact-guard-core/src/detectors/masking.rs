use sha2::{Digest, Sha256};

use crate::model::FindingCategory;

/// Short masked evidence preview: at most `min(len / 8, 4)` leading characters are shown
/// (none for values of 8 characters or fewer), so at least 87.5% of the value is hidden.
/// The length is disclosed.
#[must_use]
pub fn mask_preview(value: &str) -> String {
    let chars: Vec<char> = value.chars().filter(|c| !c.is_control()).collect();
    let n = chars.len();
    if n <= 8 {
        return format!("****[{n} chars]");
    }
    let show = (n / 8).min(4);
    let prefix: String = chars.iter().take(show).collect();
    format!("{prefix}****[{n} chars]")
}

pub const HASH_MARKER_PREFIX: &str = "[hash:sha256:";

/// Salted SHA-256 pseudonym, truncated to 16 hex characters and wrapped in a marker
/// (`[hash:sha256:0123456789abcdef]`) so sanitized output is recognisable and is not
/// re-reported as a high-entropy secret on the next scan.
#[must_use]
pub fn hash_value(value: &str, salt: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(salt.as_bytes());
    hasher.update([0u8]);
    hasher.update(value.as_bytes());
    let digest = hex::encode(hasher.finalize());
    let short: String = digest.chars().take(16).collect();
    format!("{HASH_MARKER_PREFIX}{short}]")
}

#[must_use]
pub fn fingerprint(parts: &[&str]) -> String {
    let mut hasher = Sha256::new();
    for p in parts {
        hasher.update(p.as_bytes());
        hasher.update([0x1f]);
    }
    hex::encode(hasher.finalize()).chars().take(16).collect()
}

/// Partial masking keeps minimal structure (at most the last 4 digits and never more than
/// a quarter of them for numbers, first character and domain for emails). Never used for
/// secrets or credentials.
#[must_use]
pub fn partial_mask(value: &str, category: FindingCategory) -> String {
    let _ = category;
    if let Some((local, domain)) = value.split_once('@') {
        let first: String = local.chars().take(1).collect();
        return format!("{first}***@{domain}");
    }
    let digit_count = value.chars().filter(char::is_ascii_digit).count();
    if digit_count >= 8 && digit_count * 10 >= value.chars().count() * 7 {
        let keep_from = digit_count.saturating_sub((digit_count / 4).min(4));
        let mut seen = 0usize;
        return value
            .chars()
            .map(|c| {
                if c.is_ascii_digit() {
                    seen += 1;
                    if seen > keep_from { c } else { '*' }
                } else {
                    c
                }
            })
            .collect();
    }
    let n = value.chars().count();
    if n <= 6 {
        return "*".repeat(n.max(4));
    }
    let first: String = value.chars().take(1).collect();
    let last: String = value.chars().skip(n - 1).collect();
    format!("{first}{}{last}", "*".repeat(n - 2))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn previews_never_expose_majority() {
        let secret = "sk_example_0123456789abcdefghij";
        let preview = mask_preview(secret);
        assert!(!preview.contains("0123456789"));
        assert!(preview.contains("chars]"));
        assert_eq!(mask_preview("abc"), "****[3 chars]");
    }

    #[test]
    fn partial_masks() {
        assert_eq!(
            partial_mask("4111 2222 3333 4444", FindingCategory::Pii),
            "**** **** **** 4444"
        );
        assert_eq!(
            partial_mask("alice@corp.io", FindingCategory::Pii),
            "a***@corp.io"
        );
        // Short numbers keep at most a quarter of their digits.
        assert_eq!(partial_mask("12345678", FindingCategory::Pii), "******78");
        let hashed = hash_value("x", "s");
        assert!(hashed.starts_with(HASH_MARKER_PREFIX) && hashed.ends_with(']'));
        assert_eq!(hashed.len(), HASH_MARKER_PREFIX.len() + 17);
        assert_ne!(hashed, hash_value("x", "other-salt"));
    }
}
