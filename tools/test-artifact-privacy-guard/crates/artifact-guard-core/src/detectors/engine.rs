use std::collections::HashMap;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use regex::Regex;

use crate::config::loader::{CompiledCustomRule, CompiledValueAllowlist};
use crate::config::{CompiledPolicy, DetectorsConfig};
use crate::error::GuardError;
use crate::model::{Confidence, FindingCategory, RedactionSuggestion, Severity};

use super::rules::{Family, GROUP_FIRST, Gate, PREFILTER_LITERALS, RULES, RuleSpec, Validator};
use super::validators::{
    basic_auth_valid, card_iin_known, digits_only, email_reportable, iban_valid, inn_valid,
    is_placeholder, is_public_test_card, jwt_header_valid, looks_like_reference, luhn_valid,
    pinfl_valid, shannon_entropy, snils_valid, ssn_plausible, us_phone_plausible,
};

#[derive(Debug, Clone)]
pub struct SpanMatch {
    pub rule_id: String,
    pub category: FindingCategory,
    pub severity: Severity,
    pub confidence: Confidence,
    pub start: usize,
    pub end: usize,
    pub description: String,
    pub action: RedactionSuggestion,
}

#[derive(Debug, Clone)]
pub struct SuppressedMatch {
    pub rule_id: String,
    pub severity: Severity,
    pub reason: String,
}

#[derive(Debug, Clone, Default)]
pub struct DetectionOutput {
    pub matches: Vec<SpanMatch>,
    pub suppressed: Vec<SuppressedMatch>,
}

struct CompiledRule {
    spec: &'static RuleSpec,
    regex: Regex,
}

pub struct DetectionEngine {
    rules: Vec<CompiledRule>,
    prefilter: AhoCorasick,
    entropy_token: Regex,
    custom: Vec<CompiledCustomRule>,
    detectors: DetectorsConfig,
    allowlist: Vec<CompiledValueAllowlist>,
    suppressed_rules: HashMap<String, String>,
    default_action: RedactionSuggestion,
    replacement: String,
}

const CRITICAL_SECRET_FIELDS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "pass",
    "secret",
    "clientsecret",
    "apikey",
    "xapikey",
    "apisecret",
    "accesstoken",
    "refreshtoken",
    "idtoken",
    "authtoken",
    "token",
    "bearertoken",
    "privatekey",
    "secretkey",
    "accesskey",
    "awssecretaccesskey",
    "sessiontoken",
    "xauthtoken",
    "xaccesstoken",
    "authorization",
    "proxyauthorization",
    "xamzsecuritytoken",
    "credentials",
];
const CRITICAL_SECRET_SUFFIXES: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "apikey",
    "accesstoken",
    "refreshtoken",
    "authtoken",
    "privatekey",
    "secretkey",
    "idtoken",
    "sessiontoken",
];
const SESSION_FIELDS: &[&str] = &[
    "sessionid",
    "sid",
    "jsessionid",
    "phpsessid",
    "connectsid",
    "csrftoken",
    "xcsrftoken",
    "xsrftoken",
];
const HIGH_PII_FIELDS: &[&str] = &[
    "cvv",
    "cvc",
    "cvv2",
    "securitycode",
    "cardnumber",
    "pan",
    "iban",
    "accountnumber",
    "bankaccount",
    "pinfl",
    "jshshir",
    "snils",
    "inn",
    "ssn",
    "socialsecuritynumber",
    "nationalid",
    "passport",
    "passportnumber",
    "pasport",
    "taxid",
];
const MEDIUM_PII_FIELDS: &[&str] = &[
    "dob",
    "dateofbirth",
    "birthdate",
    "birthday",
    "tugilgansana",
    "address",
    "streetaddress",
    "homeaddress",
    "street",
    "fullname",
    "firstname",
    "lastname",
    "surname",
    "fio",
];
const ENTROPY_CONTEXT: &[&str] = &[
    "key",
    "token",
    "secret",
    "auth",
    "sig",
    "credential",
    "session",
    "password",
];
const PHONE_CONTEXT: &[&str] = &["phone", "tel", "mobile", "msisdn", "телефон", "contact"];

#[must_use]
pub fn normalize_field(name: &str) -> String {
    name.chars()
        .filter(|c| !matches!(c, '-' | '_' | ' ' | '.'))
        .flat_map(char::to_lowercase)
        .collect()
}

fn secret_field_severity(nf: &str) -> Option<Severity> {
    if CRITICAL_SECRET_FIELDS.contains(&nf)
        || CRITICAL_SECRET_SUFFIXES.iter().any(|s| nf.ends_with(s))
    {
        return Some(Severity::Critical);
    }
    if SESSION_FIELDS.contains(&nf) {
        return Some(Severity::High);
    }
    None
}

fn pii_field_severity(nf: &str) -> Option<Severity> {
    if HIGH_PII_FIELDS.contains(&nf) {
        Some(Severity::High)
    } else if MEDIUM_PII_FIELDS.contains(&nf) {
        Some(Severity::Medium)
    } else {
        None
    }
}

fn is_phone_field(nf: &str) -> bool {
    nf.contains("phone")
        || nf.contains("mobile")
        || nf.contains("msisdn")
        || nf == "tel"
        || nf == "telephone"
        || nf == "telefon"
}

fn floor_char_boundary(text: &str, mut idx: usize) -> usize {
    if idx >= text.len() {
        return text.len();
    }
    while idx > 0 && !text.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn has_context(words: &[&str], text: &str, start: usize, field: Option<&str>) -> bool {
    if let Some(f) = field
        && words.iter().any(|w| f.contains(w))
    {
        return true;
    }
    let from = floor_char_boundary(text, start.saturating_sub(32));
    let window = text.get(from..start).unwrap_or_default().to_lowercase();
    words.iter().any(|w| window.contains(w))
}

fn confidence_rank(c: Confidence) -> u8 {
    match c {
        Confidence::Inconclusive => 0,
        Confidence::Possible => 1,
        Confidence::HighContext => 2,
        Confidence::ConfirmedFormat => 3,
    }
}

fn rank(m: &SpanMatch) -> u8 {
    m.severity.rank() * 10 + confidence_rank(m.confidence)
}

fn family_of(rule_id: &str) -> Family {
    if rule_id.starts_with("credential.") {
        Family::Credential
    } else if rule_id.starts_with("pii.") {
        Family::Pii
    } else if rule_id.starts_with("entropy.") {
        Family::Entropy
    } else if rule_id.starts_with("secret.") {
        Family::Secret
    } else {
        Family::Custom
    }
}

impl DetectionEngine {
    pub fn new(policy: &CompiledPolicy) -> Result<Self, GuardError> {
        let mut rules = Vec::with_capacity(RULES.len());
        for spec in RULES {
            let regex = Regex::new(spec.pattern).map_err(|e| {
                GuardError::Internal(format!("Built-in rule {} failed to compile: {e}", spec.id))
            })?;
            rules.push(CompiledRule { spec, regex });
        }
        let prefilter = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(PREFILTER_LITERALS)
            .map_err(|e| GuardError::Internal(format!("Prefilter build failed: {e}")))?;
        let entropy_token = Regex::new(r"[A-Za-z0-9+/_\-=.]{12,}")
            .map_err(|e| GuardError::Internal(format!("Entropy token regex failed: {e}")))?;

        Ok(Self {
            rules,
            prefilter,
            entropy_token,
            custom: policy.custom_rules.clone(),
            detectors: policy.config.detectors.clone(),
            allowlist: policy.allowlisted_values.clone(),
            suppressed_rules: policy.suppressed_rules.clone(),
            default_action: policy.config.redaction.default_action.into(),
            replacement: policy.config.redaction.replacement.clone(),
        })
    }

    fn family_enabled(&self, family: Family) -> bool {
        match family {
            Family::Secret => self.detectors.secrets.enabled,
            Family::Credential => self.detectors.credentials.enabled,
            Family::Pii => self.detectors.pii.enabled,
            Family::Entropy => self.detectors.entropy.enabled,
            Family::Custom => true,
        }
    }

    fn family_min_severity(&self, family: Family) -> Severity {
        match family {
            Family::Secret | Family::Entropy => self.detectors.secrets.min_severity,
            Family::Credential => self.detectors.credentials.min_severity,
            Family::Pii => self.detectors.pii.min_severity,
            Family::Custom => Severity::Info,
        }
    }

    fn region_enabled(&self, region: &str) -> bool {
        self.detectors
            .pii
            .regions
            .iter()
            .any(|r| r.eq_ignore_ascii_case(region))
    }

    fn validate(
        &self,
        spec: &RuleSpec,
        value: &str,
        text: &str,
        start: usize,
        field: Option<&str>,
    ) -> Option<(Severity, Confidence)> {
        let base = Some((spec.severity, spec.confidence));
        match spec.validator {
            Validator::None => base,
            Validator::Jwt => {
                if jwt_header_valid(value) {
                    base
                } else {
                    Some((Severity::High, Confidence::Possible))
                }
            }
            Validator::BasicAuth => {
                basic_auth_valid(value).then_some((spec.severity, spec.confidence))
            }
            Validator::Card => {
                let d = digits_only(value);
                if !(13..=19).contains(&d.len()) || !luhn_valid(&d) || !card_iin_known(&d) {
                    return None;
                }
                if is_public_test_card(&d) && self.detectors.pii.allow_test_cards_as_low {
                    Some((Severity::Low, Confidence::ConfirmedFormat))
                } else {
                    base
                }
            }
            Validator::Iban => iban_valid(value).then_some((spec.severity, spec.confidence)),
            Validator::Pinfl => pinfl_valid(value).then_some((spec.severity, spec.confidence)),
            Validator::Snils => {
                let d = digits_only(value);
                let formatted = value.contains('-') || value.contains(' ');
                (snils_valid(&d)
                    && (formatted || has_context(&["snils", "снилс"], text, start, field)))
                .then_some((spec.severity, spec.confidence))
            }
            Validator::Inn => {
                let d = digits_only(value);
                (inn_valid(&d)
                    && has_context(
                        &["inn", "инн", "tin", "taxpayer", "taxid"],
                        text,
                        start,
                        field,
                    ))
                .then_some((spec.severity, spec.confidence))
            }
            Validator::Ssn => {
                if !ssn_plausible(value) {
                    return None;
                }
                if has_context(&["ssn", "social security"], text, start, field) {
                    base
                } else {
                    Some((Severity::Medium, Confidence::Possible))
                }
            }
            Validator::Email => email_reportable(value).then_some((spec.severity, spec.confidence)),
            Validator::Phone => {
                let n = digits_only(value).len();
                if !(7..=15).contains(&n) {
                    return None;
                }
                if has_context(PHONE_CONTEXT, text, start, field) {
                    Some((Severity::High, Confidence::HighContext))
                } else {
                    base
                }
            }
            Validator::Ipv4 => {
                if value.starts_with("127.") || value == "0.0.0.0" || value == "255.255.255.255" {
                    return None;
                }
                let prev = text.get(floor_char_boundary(text, start.saturating_sub(1))..start);
                if prev.is_some_and(|p| p.eq_ignore_ascii_case("v")) {
                    return None;
                }
                base
            }
            Validator::Stripe => {
                if value.contains("_test_") {
                    Some((Severity::High, Confidence::ConfirmedFormat))
                } else {
                    base
                }
            }
            Validator::Assignment => {
                (!looks_like_reference(value)).then_some((spec.severity, spec.confidence))
            }
            Validator::AuthHeader | Validator::CookieHeader => (!value.trim().is_empty()
                && !looks_like_reference(value))
            .then_some((spec.severity, spec.confidence)),
            Validator::Pem => base,
            Validator::UsPhone => {
                if !us_phone_plausible(value) {
                    return None;
                }
                if has_context(PHONE_CONTEXT, text, start, field) {
                    Some((Severity::High, Confidence::HighContext))
                } else {
                    base
                }
            }
            Validator::Ipv6 => self
                .detectors
                .pii
                .detect_ip_addresses
                .then_some((spec.severity, spec.confidence)),
        }
    }

    fn field_rules(&self, text: &str, nf: &str, out: &mut Vec<SpanMatch>) {
        let start = text.len() - text.trim_start().len();
        let end = text.trim_end().len();
        if end <= start {
            return;
        }
        let value = &text[start..end];
        if value.chars().count() < 4 {
            return;
        }
        if let Some(sev) = secret_field_severity(nf) {
            out.push(SpanMatch {
                rule_id: "secret.sensitive_field".to_string(),
                category: FindingCategory::Secret,
                severity: sev,
                confidence: Confidence::HighContext,
                start,
                end,
                description: "Credential stored under a sensitive field name".to_string(),
                action: self.default_action,
            });
        }
        if let Some(sev) = pii_field_severity(nf) {
            out.push(SpanMatch {
                rule_id: "pii.sensitive_field".to_string(),
                category: FindingCategory::Pii,
                severity: sev,
                confidence: Confidence::HighContext,
                start,
                end,
                description: "Personal data stored under a sensitive field name".to_string(),
                action: self.default_action,
            });
        }
        if is_phone_field(nf) {
            let digits = digits_only(value).len();
            let phone_chars = value
                .chars()
                .all(|c| c.is_ascii_digit() || matches!(c, '+' | ' ' | '-' | '(' | ')' | '.'));
            if (7..=15).contains(&digits) && phone_chars {
                out.push(SpanMatch {
                    rule_id: "pii.phone_number".to_string(),
                    category: FindingCategory::Pii,
                    severity: Severity::High,
                    confidence: Confidence::HighContext,
                    start,
                    end,
                    description: "Phone number in a phone field".to_string(),
                    action: self.default_action,
                });
            }
        }
    }

    /// Runs every enabled detector over `text`. Returned matches are sorted, non-overlapping,
    /// already filtered for placeholders, allowlists, suppressions, and severity thresholds.
    #[must_use]
    pub fn detect(
        &self,
        text: &str,
        field_name: Option<&str>,
        skip_entropy: bool,
    ) -> DetectionOutput {
        let mut candidates: Vec<SpanMatch> = Vec::new();
        if text.is_empty() {
            return DetectionOutput::default();
        }
        let norm_field = field_name.map(normalize_field);
        let nf = norm_field.as_deref();

        if let Some(f) = nf {
            self.field_rules(text, f, &mut candidates);
        }

        let has_prefix = self.prefilter.is_match(text);
        let has_digit = text.bytes().any(|b| b.is_ascii_digit());
        let has_at = text.contains('@');
        let has_assign = text.contains('=') || text.contains(':');

        for rule in &self.rules {
            let spec = rule.spec;
            if !self.family_enabled(spec.family) {
                continue;
            }
            if let Some(region) = spec.region
                && !self.region_enabled(region)
            {
                continue;
            }
            if matches!(spec.validator, Validator::Ipv4 | Validator::Ipv6)
                && !self.detectors.pii.detect_ip_addresses
            {
                continue;
            }
            let gate_ok = match spec.gate {
                Gate::Prefilter => has_prefix,
                Gate::Digit => has_digit,
                Gate::At => has_at,
                Gate::Assign => has_assign,
            };
            if !gate_ok {
                continue;
            }
            for caps in rule.regex.captures_iter(text) {
                let Some(m) = (if spec.group == GROUP_FIRST {
                    (1..caps.len()).find_map(|i| caps.get(i))
                } else {
                    caps.get(spec.group)
                })
                .or_else(|| caps.get(0)) else {
                    continue;
                };
                if m.as_str().is_empty() {
                    continue;
                }
                if let Some((severity, confidence)) =
                    self.validate(spec, m.as_str(), text, m.start(), nf)
                {
                    candidates.push(SpanMatch {
                        rule_id: spec.id.to_string(),
                        category: spec.category,
                        severity,
                        confidence,
                        start: m.start(),
                        end: m.end(),
                        description: spec.description.to_string(),
                        action: self.default_action,
                    });
                }
            }
        }

        for rule in &self.custom {
            for m in rule.regex.find_iter(text) {
                if m.as_str().is_empty() {
                    continue;
                }
                candidates.push(SpanMatch {
                    rule_id: rule.id.clone(),
                    category: rule.category,
                    severity: rule.severity,
                    confidence: rule.confidence,
                    start: m.start(),
                    end: m.end(),
                    description: if rule.description.is_empty() {
                        "Custom detector match".to_string()
                    } else {
                        rule.description.clone()
                    },
                    action: rule.redact_action,
                });
            }
        }

        let entropy_cfg = &self.detectors.entropy;
        if entropy_cfg.enabled && !skip_entropy {
            let in_context = nf.is_some_and(|f| ENTROPY_CONTEXT.iter().any(|w| f.contains(w)));
            if in_context || !entropy_cfg.context_only {
                for m in self.entropy_token.find_iter(text) {
                    let token = m.as_str();
                    let mixed = token.bytes().any(|b| b.is_ascii_digit())
                        && token.bytes().any(|b| b.is_ascii_alphabetic());
                    if token.len() >= entropy_cfg.min_length
                        && mixed
                        && shannon_entropy(token) >= entropy_cfg.min_shannon_bits_per_char
                    {
                        candidates.push(SpanMatch {
                            rule_id: "entropy.high_entropy_value".to_string(),
                            category: FindingCategory::Secret,
                            severity: Severity::Medium,
                            confidence: Confidence::Possible,
                            start: m.start(),
                            end: m.end(),
                            description: "High-entropy token in credential-like context"
                                .to_string(),
                            action: self.default_action,
                        });
                    }
                }
            }
        }

        let mut out = DetectionOutput::default();
        let mut kept: Vec<SpanMatch> = Vec::with_capacity(candidates.len());
        for c in candidates {
            let value = text.get(c.start..c.end).unwrap_or_default();
            if is_placeholder(value, &self.replacement) {
                continue;
            }
            let family = family_of(&c.rule_id);
            if family != Family::Custom && c.severity < self.family_min_severity(family) {
                continue;
            }
            if let Some(allow) = self.allowlist.iter().find(|a| a.regex.is_match(value)) {
                out.suppressed.push(SuppressedMatch {
                    rule_id: c.rule_id.clone(),
                    severity: c.severity,
                    reason: allow.reason.clone(),
                });
                continue;
            }
            if let Some(reason) = self.suppressed_rules.get(&c.rule_id) {
                out.suppressed.push(SuppressedMatch {
                    rule_id: c.rule_id.clone(),
                    severity: c.severity,
                    reason: reason.clone(),
                });
                continue;
            }
            kept.push(c);
        }

        kept.sort_by_key(|c| (c.start, std::cmp::Reverse(c.end)));
        let mut merged: Vec<SpanMatch> = Vec::with_capacity(kept.len());
        for c in kept {
            if let Some(last) = merged.last_mut()
                && c.start < last.end
            {
                if rank(&c) > rank(last) {
                    *last = c;
                } else if rank(&c) == rank(last) {
                    last.end = last.end.max(c.end);
                }
                continue;
            }
            merged.push(c);
        }
        out.matches = merged;
        out
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::config::{PolicyConfig, validate_policy};

    fn engine() -> DetectionEngine {
        let policy = validate_policy(PolicyConfig::default()).unwrap();
        DetectionEngine::new(&policy).unwrap()
    }

    #[test]
    fn detects_db_uri_password_only() {
        let e = engine();
        let text = "conn=postgres://qa_admin:Sup3rS3cretPw@db.internal:5432/app";
        let out = e.detect(text, None, false);
        let m = out
            .matches
            .iter()
            .find(|m| m.rule_id == "credential.database_uri")
            .unwrap();
        assert_eq!(&text[m.start..m.end], "Sup3rS3cretPw");
    }

    #[test]
    fn field_context_and_placeholders() {
        let e = engine();
        assert!(
            !e.detect("Hunter2!Strong", Some("password"), false)
                .matches
                .is_empty()
        );
        assert!(
            e.detect("[REDACTED]", Some("password"), false)
                .matches
                .is_empty()
        );
        assert!(e.detect("dark", Some("theme"), false).matches.is_empty());
        assert!(
            e.detect("Bearer", Some("token_type"), false)
                .matches
                .is_empty()
        );
    }

    #[test]
    fn overlapping_matches_merge() {
        let e = engine();
        let out = e.detect(
            "Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345",
            None,
            false,
        );
        assert_eq!(out.matches.len(), 1);
    }

    #[test]
    fn invalid_card_is_ignored() {
        let e = engine();
        assert!(
            e.detect("order 4532015112830368 total", None, false)
                .matches
                .iter()
                .all(|m| m.rule_id != "pii.payment_card")
        );
    }
}
