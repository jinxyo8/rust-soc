//! Field masking before text goes to an outside AI provider.
//!
//! IPv4 and IPv6 addresses, email addresses and 12-digit cloud account ids
//! are replaced with placeholders (`IP_1`, `EMAIL_1`, `ACCOUNT_1`). The
//! model copies placeholders into its SQL, and [`Masks::unmask`] puts the
//! real values back before the SQL is checked and shown.

use std::collections::HashMap;
use std::sync::LazyLock;

use regex::Regex;

static PATTERNS: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    vec![
        (
            "EMAIL",
            Regex::new(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}").unwrap(),
        ),
        (
            "IP",
            Regex::new(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
                .unwrap(),
        ),
        (
            "IP",
            // Candidates only; each match must also parse as an IPv6 address.
            Regex::new(r"[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}").unwrap(),
        ),
        ("ACCOUNT", Regex::new(r"\b\d{12}\b").unwrap()),
    ]
});

/// Placeholder to real value pairs from one [`mask`] call.
#[derive(Debug, Default, Clone)]
pub struct Masks {
    pairs: Vec<(String, String)>,
    /// Value to its index in `pairs`, and placeholders made per kind: a
    /// result with many distinct values costs one lookup each.
    index: HashMap<String, usize>,
    counts: HashMap<&'static str, usize>,
}

fn word_char(c: Option<char>) -> bool {
    c.is_some_and(|c| c.is_alphanumeric() || c == '_')
}

impl Masks {
    /// Replaces placeholders with the original values. Longer placeholders
    /// go first so `IP_10` is not hit by `IP_1`.
    pub fn unmask(&self, text: &str) -> String {
        let mut pairs = self.pairs.clone();
        pairs.sort_by_key(|(p, _)| std::cmp::Reverse(p.len()));
        let mut out = text.to_string();
        for (placeholder, value) in &pairs {
            out = out.replace(placeholder, value);
        }
        out
    }

    /// [`unmask`](Self::unmask), with a space between a restored value and
    /// a letter, digit or `_` written right next to it, so that masking the
    /// text again finds the value (its patterns need a word boundary). For
    /// text that goes on to another model run.
    pub fn unmask_apart(&self, text: &str) -> String {
        let mut pairs = self.pairs.clone();
        pairs.sort_by_key(|(p, _)| std::cmp::Reverse(p.len()));
        let word = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
        let mut out = text.to_string();
        for (placeholder, value) in &pairs {
            let mut next = String::with_capacity(out.len());
            let mut rest = out.as_str();
            while let Some(i) = rest.find(placeholder.as_str()) {
                let before = &rest[..i];
                let after = &rest[i + placeholder.len()..];
                next.push_str(before);
                if word(next.chars().next_back()) {
                    next.push(' ');
                }
                next.push_str(value);
                if word(after.chars().next()) {
                    next.push(' ');
                }
                rest = after;
            }
            next.push_str(rest);
            out = next;
        }
        out
    }

    /// [`unmask`](Self::unmask) of whole placeholders only: `IP_1` is put
    /// back, `xIP_1` or `IP_1_b` are left as they are. Also returns the
    /// values put back.
    pub fn unmask_whole(&self, text: &str) -> (String, Vec<String>) {
        let mut pairs = self.pairs.clone();
        pairs.sort_by_key(|(p, _)| std::cmp::Reverse(p.len()));
        let mut out = text.to_string();
        let mut restored = Vec::new();
        for (placeholder, value) in &pairs {
            let mut next = String::with_capacity(out.len());
            let mut rest = out.as_str();
            while let Some(i) = rest.find(placeholder.as_str()) {
                let before = &rest[..i];
                let after = &rest[i + placeholder.len()..];
                next.push_str(before);
                if word_char(next.chars().next_back()) || word_char(after.chars().next()) {
                    next.push_str(placeholder);
                } else {
                    next.push_str(value);
                    if !restored.contains(value) {
                        restored.push(value.clone());
                    }
                }
                rest = after;
            }
            next.push_str(rest);
            out = next;
        }
        (out, restored)
    }

    pub fn is_empty(&self) -> bool {
        self.pairs.is_empty()
    }

    fn placeholder_of(&self, value: &str) -> Option<&str> {
        self.index.get(value).map(|&i| self.pairs[i].0.as_str())
    }
}

/// Masks identifiers in `text`. The same value always maps to the same
/// placeholder within one call.
pub fn mask(text: &str) -> (String, Masks) {
    let mut masks = Masks::default();
    let out = mask_with(text, &mut masks);
    (out, masks)
}

/// Masks several texts with one table, so a value gets the same placeholder
/// everywhere in a conversation (an alert, then query results, then more).
#[derive(Debug, Default, Clone)]
pub struct Masker {
    masks: Masks,
}

impl Masker {
    pub fn mask(&mut self, text: &str) -> String {
        mask_with(text, &mut self.masks)
    }

    pub fn unmask(&self, text: &str) -> String {
        self.masks.unmask(text)
    }

    pub fn masks(&self) -> &Masks {
        &self.masks
    }

    /// [`mask`](Self::mask) for text that may echo `restored` values (put
    /// back into what was sent out): they are replaced wherever they stand,
    /// even next to letters, where the patterns would miss them, unless a
    /// digit next to them makes them part of a longer number.
    pub fn mask_echo(&mut self, text: &str, restored: &[String]) -> String {
        let mut out = text.to_string();
        let mut values: Vec<&String> = restored.iter().collect();
        values.sort_by_key(|v| std::cmp::Reverse(v.len()));
        for value in values {
            let Some(placeholder) = self.masks.placeholder_of(value).map(str::to_string) else {
                continue;
            };
            let digit = |c: Option<char>| c.is_some_and(|c| c.is_ascii_digit());
            let mut next = String::with_capacity(out.len());
            let mut rest = out.as_str();
            while let Some(i) = rest.find(value.as_str()) {
                let before = &rest[..i];
                let after = &rest[i + value.len()..];
                next.push_str(before);
                if digit(next.chars().next_back()) || digit(after.chars().next()) {
                    next.push_str(value);
                } else {
                    next.push_str(&placeholder);
                }
                rest = after;
            }
            next.push_str(rest);
            out = next;
        }
        mask_with(&out, &mut self.masks)
    }
}

/// Masks `text`, reusing and extending `masks`.
pub fn mask_with(text: &str, masks: &mut Masks) -> String {
    let mut out = text.to_string();
    for (kind, re) in PATTERNS.iter() {
        let mut next = String::with_capacity(out.len());
        let mut last = 0;
        for m in re.find_iter(&out) {
            next.push_str(&out[last..m.start()]);
            let value = m.as_str().to_string();
            if m.as_str().contains(':') && m.as_str().parse::<std::net::Ipv6Addr>().is_err() {
                next.push_str(&value);
                last = m.end();
                continue;
            }
            let placeholder = match masks.placeholder_of(&value) {
                Some(p) => p.to_string(),
                None => {
                    let n = masks.counts.entry(kind).or_default();
                    *n += 1;
                    let p = format!("{kind}_{n}");
                    masks.index.insert(value.clone(), masks.pairs.len());
                    masks.pairs.push((p.clone(), value));
                    p
                }
            };
            next.push_str(&placeholder);
            last = m.end();
        }
        next.push_str(&out[last..]);
        out = next;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_and_restores() {
        let q =
            "logins from 10.0.0.1 and 10.0.0.1 by bob@example.com in 123456789012 via fe80::1:2:3";
        let (m, masks) = mask(q);
        assert_eq!(
            m,
            "logins from IP_1 and IP_1 by EMAIL_1 in ACCOUNT_1 via IP_2"
        );
        assert_eq!(masks.unmask(&m), q);
    }

    #[test]
    fn masker_keeps_placeholders_across_texts() {
        let mut m = Masker::default();
        assert_eq!(m.mask("from 10.0.0.1"), "from IP_1");
        assert_eq!(m.mask("10.0.0.2 then 10.0.0.1"), "IP_2 then IP_1");
        assert_eq!(m.unmask("IP_2,IP_1"), "10.0.0.2,10.0.0.1");
    }

    #[test]
    fn restored_values_next_to_words_are_masked_again() {
        let (masked, masks) = mask("account 123456789012 from 10.0.0.5");
        let acct = masked.split_whitespace().nth(1).unwrap().to_string();
        let ip = masked.split_whitespace().last().unwrap().to_string();
        let model = format!("Did x{acct}y log in from {ip}?");
        // Restored next to letters, the account would hide from masking.
        assert!(!mask(&masks.unmask(&model)).0.contains("ACCOUNT"));
        let apart = masks.unmask_apart(&model);
        assert_eq!(apart, "Did x 123456789012 y log in from 10.0.0.5?");
        let again = mask(&apart).0;
        assert!(
            !again.contains("123456789012") && !again.contains("10.0.0.5"),
            "{again}"
        );
    }

    #[test]
    fn whole_placeholders_only_and_echoes_masked_again() {
        let mut m = Masker::default();
        assert_eq!(
            m.mask("ip 10.0.0.1 acct 123456789012"),
            "ip IP_1 acct ACCOUNT_1"
        );
        let (args, restored) = m
            .masks()
            .unmask_whole(r#"{"q": "IP_1", "r": "xACCOUNT_1", "s": "IP_1_b"}"#);
        assert_eq!(
            args,
            r#"{"q": "10.0.0.1", "r": "xACCOUNT_1", "s": "IP_1_b"}"#
        );
        assert_eq!(restored, vec!["10.0.0.1".to_string()]);
        // A tool echoes the value next to a letter; IP patterns need a
        // word boundary and would miss it. A longer number is left alone.
        let back = m.mask_echo("found user_10.0.0.1 and 10.0.0.12", &restored);
        assert_eq!(back, "found user_IP_1 and IP_2");
    }

    #[test]
    fn many_distinct_values_keep_their_numbers() {
        let text: Vec<String> = (0..3000)
            .map(|i| format!("10.{}.{}.1", i / 250, i % 250))
            .collect();
        let mut m = Masker::default();
        let out = m.mask(&text.join(" "));
        assert!(out.ends_with("IP_3000"));
        assert_eq!(m.mask("10.0.0.1"), "IP_1");
    }

    #[test]
    fn leaves_plain_text_alone() {
        let text = "本周谁创建了访问密钥？ last 7 days at 10:30:00";
        let (m, masks) = mask(text);
        assert_eq!(m, text);
        assert!(masks.is_empty());
    }

    #[test]
    fn many_placeholders_unmask_correctly() {
        let ips: Vec<String> = (1..=11).map(|i| format!("10.0.0.{i}")).collect();
        let (m, masks) = mask(&ips.join(" "));
        assert!(m.contains("IP_11"));
        assert_eq!(masks.unmask(&m), ips.join(" "));
    }
}
