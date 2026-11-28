//! Field masking before text goes to an outside AI provider.
//!
//! IPv4 and IPv6 addresses, email addresses and 12-digit cloud account ids
//! are replaced with placeholders (`IP_1`, `EMAIL_1`, `ACCOUNT_1`). The
//! model copies placeholders into its SQL, and [`Masks::unmask`] puts the
//! real values back before the SQL is checked and shown.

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

    pub fn is_empty(&self) -> bool {
        self.pairs.is_empty()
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
            let placeholder = match masks.pairs.iter().find(|(_, v)| *v == value) {
                Some((p, _)) => p.clone(),
                None => {
                    let n = masks
                        .pairs
                        .iter()
                        .filter(|(p, _)| p.starts_with(kind))
                        .count()
                        + 1;
                    let p = format!("{kind}_{n}");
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
