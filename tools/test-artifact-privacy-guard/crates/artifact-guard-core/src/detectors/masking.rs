use sha2::{Digest, Sha256};

use crate::model::FindingCategory;

/// Short masked evidence preview: at least ~87% of characters hidden, length disclosed.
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

#[must_use]
pub fn hash_value(value: &str, salt: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(salt.as_bytes());
    hasher.update([0u8]);
    hasher.update(value.as_bytes());
    let digest = hex::encode(hasher.finalize());
    digest.chars().take(16).collect()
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

/// Partial masking keeps minimal structure (last 4 digits for numbers, first character and
/// domain for emails). Never used for secrets or credentials.
#[must_use]
pub fn partial_mask(value: &str, category: FindingCategory) -> String {
    let _ = category;
    if let Some((local, domain)) = value.split_once('@') {
        let first: String = local.chars().take(1).collect();
        return format!("{first}***@{domain}");
    }
    let digit_count = value.chars().filter(char::is_ascii_digit).count();
    if digit_count >= 8 && digit_count * 10 >= value.chars().count() * 7 {
        let keep_from = digit_count.saturating_sub(4);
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
        assert_eq!(hash_value("x", "s").len(), 16);
    }
}
