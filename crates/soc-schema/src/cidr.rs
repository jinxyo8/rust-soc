//! CIDR matches as SQL that runs the same on every store.
//!
//! [`condition`] turns `field` and `10.0.0.0/8` into a boolean SQL
//! expression. It is used by Sigma's `cidr` modifier, the pipe language's
//! `cidrmatch` and Discover filters, so all three agree.
//!
//! - **IPv4** is plain SQL: a strict dotted-quad regex (no leading zeros, no
//!   spaces, as Rust and GreptimeDB parse addresses) and `LIKE` patterns on
//!   whole octets. It needs no store function, so nothing can fail on text
//!   that is not an address.
//! - **IPv6** calls `ipv6_in_range(field, 'net/len')`. GreptimeDB fails the
//!   whole query on text that is not an IPv6 address, so the call sits in
//!   `CASE WHEN <ipv6 regex> THEN ... ELSE FALSE END`: only text the regex
//!   accepts reaches it, and every such text is a valid address.
//!
//! An IPv4 range does not match IPv4-mapped IPv6 text (`::ffff:10.0.0.1`),
//! and an IPv6 range does not match the mapped or embedded IPv4 forms.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// A dotted quad of decimal octets without leading zeros.
pub const IPV4_REGEX: &str = r"^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])$";

/// Hex IPv6 addresses, full or with one `::`, any case. Embedded IPv4 and
/// zone ids are left out, so every text it accepts parses as an address.
pub const IPV6_REGEX: &str = "(?i)^(([0-9a-f]{1,4}:){7}[0-9a-f]{1,4}\
|([0-9a-f]{1,4}:){1,7}:\
|([0-9a-f]{1,4}:){1,6}:[0-9a-f]{1,4}\
|([0-9a-f]{1,4}:){1,5}(:[0-9a-f]{1,4}){1,2}\
|([0-9a-f]{1,4}:){1,4}(:[0-9a-f]{1,4}){1,3}\
|([0-9a-f]{1,4}:){1,3}(:[0-9a-f]{1,4}){1,4}\
|([0-9a-f]{1,4}:){1,2}(:[0-9a-f]{1,4}){1,5}\
|[0-9a-f]{1,4}:(:[0-9a-f]{1,4}){1,6}\
|:((:[0-9a-f]{1,4}){1,7}|:))$";

/// A parsed range with its host bits cleared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cidr {
    V4(Ipv4Addr, u8),
    V6(Ipv6Addr, u8),
}

impl Cidr {
    /// Parses `addr/len` or a bare address (a single host). Host bits are
    /// cleared, so `10.1.2.3/8` is `10.0.0.0/8`.
    pub fn parse(text: &str) -> Result<Cidr, String> {
        let text = text.trim();
        let (addr, len) = match text.split_once('/') {
            Some((a, l)) => (
                a,
                Some(
                    l.parse::<u8>()
                        .map_err(|_| format!("{text:?} has a bad prefix length"))?,
                ),
            ),
            None => (text, None),
        };
        match addr
            .parse::<IpAddr>()
            .map_err(|_| format!("{text:?} is not an IP range like 10.0.0.0/8 or 2001:db8::/32"))?
        {
            IpAddr::V4(a) => {
                let len = len.unwrap_or(32);
                if len > 32 {
                    return Err(format!("{text:?}: an IPv4 prefix is at most 32"));
                }
                let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
                Ok(Cidr::V4(Ipv4Addr::from(u32::from(a) & mask), len))
            }
            IpAddr::V6(a) => {
                let len = len.unwrap_or(128);
                if len > 128 {
                    return Err(format!("{text:?}: an IPv6 prefix is at most 128"));
                }
                let mask = if len == 0 {
                    0
                } else {
                    u128::MAX << (128 - len)
                };
                Ok(Cidr::V6(Ipv6Addr::from(u128::from(a) & mask), len))
            }
        }
    }

    /// Whether an address (as text) is in the range; false for text that is
    /// not an address.
    pub fn contains(&self, ip: &str) -> bool {
        match (self, ip.parse::<IpAddr>()) {
            (Cidr::V4(net, len), Ok(IpAddr::V4(a))) => {
                let mask = if *len == 0 { 0 } else { u32::MAX << (32 - len) };
                u32::from(a) & mask == u32::from(*net)
            }
            (Cidr::V6(net, len), Ok(IpAddr::V6(a))) => {
                let mask = if *len == 0 {
                    0
                } else {
                    u128::MAX << (128 - len)
                };
                u128::from(a) & mask == u128::from(*net)
            }
            _ => false,
        }
    }
}

impl std::fmt::Display for Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Cidr::V4(a, l) => write!(f, "{a}/{l}"),
            Cidr::V6(a, l) => write!(f, "{a}/{l}"),
        }
    }
}

fn lit(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// `(a OR b ...)` nested in halves, so long lists stay shallow for planners
/// that recurse on a chain of ORs.
fn any_of(parts: &[String]) -> String {
    if parts.len() <= 8 {
        format!("({})", parts.join(" OR "))
    } else {
        let (a, b) = parts.split_at(parts.len() / 2);
        format!("({} OR {})", any_of(a), any_of(b))
    }
}

/// A boolean SQL expression that is true when the text expression `field`
/// holds an address in `range`. Fails on a range that does not parse.
pub fn condition(field: &str, range: &str) -> Result<String, String> {
    Ok(match Cidr::parse(range)? {
        Cidr::V4(net, len) => {
            let shape = format!("regexp_like({field}, {})", lit(IPV4_REGEX));
            let o = net.octets();
            let whole = (len / 8) as usize;
            let rest = len % 8;
            let fixed: Vec<String> = o[..whole].iter().map(u8::to_string).collect();
            let patterns: Vec<String> = if len == 0 {
                Vec::new()
            } else if len == 32 {
                vec![format!("{field} = {}", lit(&net.to_string()))]
            } else if rest == 0 {
                vec![format!(
                    "{field} LIKE {}",
                    lit(&format!("{}.%", fixed.join(".")))
                )]
            } else {
                let first = o[whole] as u16;
                let count = 1u16 << (8 - rest);
                (first..first + count)
                    .map(|v| {
                        let mut parts = fixed.clone();
                        parts.push(v.to_string());
                        if whole == 3 {
                            format!("{field} = {}", lit(&parts.join(".")))
                        } else {
                            format!("{field} LIKE {}", lit(&format!("{}.%", parts.join("."))))
                        }
                    })
                    .collect()
            };
            if patterns.is_empty() {
                shape
            } else {
                format!("({shape} AND {})", any_of(&patterns))
            }
        }
        cidr @ Cidr::V6(..) => format!(
            "(CASE WHEN regexp_like({field}, {}) THEN ipv6_in_range({field}, {}) ELSE FALSE END)",
            lit(IPV6_REGEX),
            lit(&cidr.to_string())
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_parse_and_clear_host_bits() {
        assert_eq!(Cidr::parse("10.1.2.3/8").unwrap().to_string(), "10.0.0.0/8");
        assert_eq!(
            Cidr::parse("192.168.1.7").unwrap().to_string(),
            "192.168.1.7/32"
        );
        assert_eq!(
            Cidr::parse("2001:db8:1::5/32").unwrap().to_string(),
            "2001:db8::/32"
        );
        for bad in [
            "10.0.0.0/33",
            "10.0.0/8",
            "x",
            "",
            "::/129",
            "10.0.0.0/-1",
            "010.0.0.0/8",
        ] {
            assert!(Cidr::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn contains_follows_the_prefix() {
        let c = Cidr::parse("10.0.0.0/9").unwrap();
        assert!(c.contains("10.127.255.255"));
        assert!(!c.contains("10.128.0.0"));
        assert!(!c.contains("2001:db8::1"));
        assert!(!c.contains(""));
        assert!(Cidr::parse("0.0.0.0/0").unwrap().contains("1.2.3.4"));
        assert!(
            Cidr::parse("2001:db8::/32")
                .unwrap()
                .contains("2001:DB8::1")
        );
    }

    #[test]
    fn ipv4_patterns_cover_whole_octets_and_split_ones() {
        let c = condition("ip", "10.0.0.0/8").unwrap();
        assert!(c.contains("ip LIKE '10.%'"), "{c}");
        let c = condition("ip", "192.168.4.0/22").unwrap();
        for v in 4..8 {
            assert!(c.contains(&format!("ip LIKE '192.168.{v}.%'")), "{c}");
        }
        assert!(!c.contains("192.168.8."), "{c}");
        let c = condition("ip", "10.0.0.8/30").unwrap();
        for v in 8..12 {
            assert!(c.contains(&format!("ip = '10.0.0.{v}'")), "{c}");
        }
        assert!(
            condition("ip", "1.2.3.4")
                .unwrap()
                .contains("ip = '1.2.3.4'")
        );
        assert!(!condition("ip", "0.0.0.0/0").unwrap().contains("LIKE"));
        assert!(condition("ip", "10.0.0.0/33").is_err());
    }

    #[test]
    fn ipv6_is_guarded() {
        let c = condition("ip", "2001:db8::/32").unwrap();
        assert!(c.starts_with("(CASE WHEN regexp_like(ip, '(?i)^"), "{c}");
        assert!(c.contains("THEN ipv6_in_range(ip, '2001:db8::/32') ELSE FALSE END"));
    }

    /// Every text the regexes accept parses as an address, so the guarded
    /// store function never sees anything it would fail on.
    #[test]
    fn regexes_accept_only_addresses() {
        let v4 = regex::Regex::new(IPV4_REGEX).unwrap();
        let v6 = regex::Regex::new(IPV6_REGEX).unwrap();
        let samples = [
            "1.2.3.4",
            "255.255.255.255",
            "0.0.0.0",
            "01.2.3.4",
            "1.2.3",
            "1.2.3.4.5",
            "256.1.1.1",
            " 1.2.3.4",
            "1.2.3.4 ",
            "::",
            "::1",
            "1::",
            "1:2:3:4:5:6:7:8",
            "1:2:3:4:5:6:7::",
            "::2:3:4:5:6:7:8",
            "1::8",
            "fe80::1%eth0",
            "::ffff:1.2.3.4",
            "1:2:3:4:5:6:7:8:9",
            "1::2::3",
            "12345::1",
            "2001:DB8::1",
            "abcd:ef01:2345:6789:abcd:ef01:2345:6789",
            ":1",
            "1:",
            ":::",
            "g::1",
            "",
            "localhost",
        ];
        for s in samples {
            if v4.is_match(s) {
                assert!(s.parse::<Ipv4Addr>().is_ok(), "v4 regex took {s:?}");
            } else {
                assert!(s.parse::<Ipv4Addr>().is_err(), "v4 regex missed {s:?}");
            }
            if v6.is_match(s) {
                assert!(s.parse::<Ipv6Addr>().is_ok(), "v6 regex took {s:?}");
            }
        }
        for s in [
            "::",
            "::1",
            "1::",
            "1::8",
            "2001:DB8::1",
            "1:2:3:4:5:6:7:8",
            "fe80::a:b",
        ] {
            assert!(v6.is_match(s), "v6 regex missed {s:?}");
        }
        // Exhaustive over short forms: every accepted text parses.
        let groups = ["", "0", "1", "ab", "ffff"];
        for a in groups {
            for b in groups {
                for sep in [":", "::"] {
                    for c in groups {
                        let s = format!("{a}{sep}{b}:{c}");
                        if v6.is_match(&s) {
                            assert!(s.parse::<Ipv6Addr>().is_ok(), "{s:?}");
                        }
                    }
                }
            }
        }
    }
}
