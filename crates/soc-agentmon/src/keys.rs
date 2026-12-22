//! Model API keys in logs (ADR 0047, rule 4).
//!
//! A key for a model API that shows up in a command line, a web log or any
//! other record has leaked: whoever can read those logs can spend it, and
//! an agent that prints it may be under someone else's control. The
//! tagger finds keys by their published prefixes, records the provider and
//! a fingerprint in `unmapped.secret`, and replaces the key in the stored
//! text, so rust-soc does not become one more place the key sits. That
//! covers the copies a record keeps of a key it names: auditd writes an
//! argument with a space (`-H 'x-api-key: sk-ant-...'`) as hex, next to the
//! command line the parser decoded, and cuts the process title short.

use std::sync::LazyLock;

use regex::Regex;
use sha2::{Digest, Sha256};

/// Key formats, most specific first (`sk-ant-` before plain `sk-`).
const FORMATS: &[(&str, &str)] = &[
    (
        "anthropic",
        r"sk-ant-(?:api|admin|oat)\d{2}-[A-Za-z0-9_\-]{80,120}",
    ),
    ("openrouter", r"sk-or-v1-[a-f0-9]{64}"),
    (
        "openai",
        r"sk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{40,200}",
    ),
    ("openai", r"sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}"),
    ("deepseek", r"sk-[a-f0-9]{32}"),
    ("google", r"AIza[0-9A-Za-z_\-]{35}"),
    ("groq", r"gsk_[A-Za-z0-9]{52}"),
    ("xai", r"xai-[A-Za-z0-9]{80}"),
    ("huggingface", r"hf_[A-Za-z]{34}"),
];

static PATTERN: LazyLock<Regex> = LazyLock::new(|| {
    let alts: Vec<String> = FORMATS
        .iter()
        .enumerate()
        .map(|(i, (_, re))| format!(r"(?P<k{i}>{re})"))
        .collect();
    // Keys stand alone: not inside a longer run of key characters.
    Regex::new(&format!(
        r"(?:^|[^A-Za-z0-9_\-])(?:{})(?:$|[^A-Za-z0-9_\-])",
        alts.join("|")
    ))
    .expect("key patterns")
});

/// Cheap test before the regular expression.
fn may_hold(text: &str) -> bool {
    ["sk-", "AIza", "gsk_", "xai-", "hf_"]
        .iter()
        .any(|p| text.contains(p))
}

/// A key found in a text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundKey {
    pub provider: &'static str,
    /// The first 12 hex digits of the key's SHA-256: the same key found
    /// twice has the same fingerprint, and the key cannot be read back.
    pub fingerprint: String,
    /// What the key is replaced with: its first characters and last four.
    pub masked: String,
}

fn found(provider: &'static str, key: &str) -> FoundKey {
    let digest = Sha256::digest(key.as_bytes());
    let prefix: String = key.chars().take(7).collect();
    let tail: String = key
        .chars()
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    FoundKey {
        provider,
        fingerprint: hex::encode(&digest[..6]),
        masked: format!("{prefix}...{tail}[redacted]"),
    }
}

/// How much of a key a copy must hold to be masked as one.
const COPY_LEN: usize = 20;

/// Masks what is left of `key` in `text`: copies written as hex, and copies
/// cut short, which the key's own format no longer matches.
fn mask_copies(text: &mut String, key: &str, masked: &str) {
    let forms = [
        (key.to_string(), masked.to_string(), 1),
        (hex::encode_upper(key), hex::encode_upper(masked), 2),
        (hex::encode(key), hex::encode(masked), 2),
    ];
    for (whole, mask, width) in &forms {
        // Keys are ASCII, so every index below is a character boundary.
        let start = &whole[..(COPY_LEN * width).min(whole.len())];
        let mut from = 0;
        while let Some(at) = text[from..].find(start).map(|i| from + i) {
            let len = text.as_bytes()[at..]
                .iter()
                .zip(whole.as_bytes())
                .take_while(|(a, b)| a == b)
                .count();
            // Hex digits go in pairs.
            let end = at + len / width * width;
            text.replace_range(at..end, mask);
            from = at + mask.len();
        }
    }
}

/// The keys in `text` (at most 10), and the text with them masked, hex and
/// cut copies included.
pub fn scan(text: &str) -> (Vec<FoundKey>, Option<String>) {
    if !may_hold(text) {
        return (Vec::new(), None);
    }
    let mut keys = Vec::new();
    let mut whole: Vec<(&str, String)> = Vec::new();
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    for c in PATTERN.captures_iter(text) {
        let Some((i, m)) =
            (0..FORMATS.len()).find_map(|i| c.name(&format!("k{i}")).map(|m| (i, m)))
        else {
            continue;
        };
        let f = found(FORMATS[i].0, m.as_str());
        out.push_str(&text[last..m.start()]);
        out.push_str(&f.masked);
        last = m.end();
        if !whole.iter().any(|(k, _)| *k == m.as_str()) {
            whole.push((m.as_str(), f.masked.clone()));
        }
        if !keys
            .iter()
            .any(|k: &FoundKey| k.fingerprint == f.fingerprint)
            && keys.len() < 10
        {
            keys.push(f);
        }
    }
    if keys.is_empty() {
        return (keys, None);
    }
    out.push_str(&text[last..]);
    for (key, masked) in &whole {
        mask_copies(&mut out, key, masked);
    }
    (keys, Some(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_and_masks_model_keys() {
        let ant = format!("sk-ant-api03-{}", "A1b2".repeat(24));
        let line = format!("curl -H 'x-api-key: {ant}' https://api.anthropic.com/v1/messages");
        let (keys, masked) = scan(&line);
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].provider, "anthropic");
        assert_eq!(keys[0].fingerprint.len(), 12);
        let masked = masked.unwrap();
        assert!(!masked.contains(&ant), "{masked}");
        assert!(masked.contains("sk-ant-...A1b2[redacted]"), "{masked}");
        assert!(masked.ends_with("/v1/messages"));

        let google = format!("AIza{}", "x".repeat(35));
        let ds = format!("sk-{}", "0123456789abcdef".repeat(2));
        let (keys, _) = scan(&format!(
            "GEMINI_API_KEY={google} DEEPSEEK={ds} again {google}"
        ));
        let providers: Vec<_> = keys.iter().map(|k| k.provider).collect();
        assert_eq!(providers, ["google", "deepseek"], "one entry per key");

        // Look-alikes: too short, inside a longer word, ordinary text.
        for t in [
            "sk-learn is a library",
            "task-1234",
            &format!("xsk-{}", "0123456789abcdef".repeat(2)),
            &format!("sk-{}", "0123456789abcdef".repeat(3)),
            "AIzaShort",
        ] {
            assert_eq!(scan(t), (Vec::new(), None), "{t}");
        }
    }

    /// An auditd record keeps the key three ways: decoded in the command
    /// line, as hex in the EXECVE argument, and cut at 128 bytes in the
    /// process title.
    #[test]
    fn hex_and_cut_copies_of_a_key_are_masked() {
        let key = format!("sk-ant-api03-{}", "Ab1_".repeat(24));
        let header = format!("x-api-key: {key}");
        for hex_of in [hex::encode_upper::<&[u8]>, hex::encode::<&[u8]>] {
            let record = serde_json::json!({
                "CommandLine": format!("curl -H {header}"),
                "raw": format!(
                    "a2={} proctitle={}",
                    hex_of(header.as_bytes()),
                    hex_of(&header.as_bytes()[..70])
                ),
                "proctitle": &header[..70],
            })
            .to_string();
            let (keys, masked) = scan(&record);
            assert_eq!(keys.len(), 1, "copies are the same key");
            let masked = masked.unwrap();
            let start = &key[..COPY_LEN];
            assert!(!masked.contains(start), "{masked}");
            assert!(!masked.contains(&hex_of(start.as_bytes())), "{masked}");
            // Still JSON, and the hex still reads as text.
            let v: serde_json::Value = serde_json::from_str(&masked).unwrap();
            let raw = v["raw"].as_str().unwrap();
            let arg = raw.split(' ').next().unwrap().trim_start_matches("a2=");
            let text = String::from_utf8(hex::decode(arg).unwrap()).unwrap();
            assert_eq!(text, "x-api-key: sk-ant-...Ab1_[redacted]");
        }
    }
}
