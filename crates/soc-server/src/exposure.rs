//! Startup checks for a server other machines can reach.
//!
//! When the API listens beyond loopback, settings that are fine on a laptop
//! let anyone on the network in: an open API (no users and no API token), a
//! short API token, an HTTP source that takes events from anyone, or a
//! forwarder that must hold the admin API token because its source has no
//! token of its own. In the `production` profile (the default) any of these
//! stops startup; in `lab` they are logged as warnings.

use std::net::IpAddr;

use soc_secrets::Secrets;

use crate::config::Config;

/// Shortest API token accepted on a reachable server (`openssl rand -hex 32`
/// gives 64 characters).
pub const MIN_API_TOKEN: usize = 32;
/// Shortest token of an HTTP source on a reachable server.
pub const MIN_SOURCE_TOKEN: usize = 16;

/// True when `listen` (`host:port`) only accepts connections from this
/// machine: `localhost`, `127.0.0.0/8` or `::1`.
pub fn is_loopback(listen: &str) -> bool {
    let host = match listen.rsplit_once(':') {
        Some((h, _)) => h,
        None => listen,
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// What makes this configuration unsafe for a reachable server; empty when
/// the API listens on loopback only.
pub fn problems(
    cfg: &Config,
    api_token: Option<&str>,
    has_users: bool,
    secrets: &dyn Secrets,
) -> Vec<String> {
    if is_loopback(&cfg.api.listen) {
        return Vec::new();
    }
    let mut out = Vec::new();
    match api_token {
        None if !has_users => out.push(format!(
            "the API is open: there are no users and no API token ({}). Create the first admin with \
             `soc-server create-admin <name>` while the server is stopped",
            cfg.api.token_env
        )),
        Some(t) if t.chars().count() < MIN_API_TOKEN => out.push(format!(
            "the API token ({}) has {} characters; use at least {MIN_API_TOKEN} (openssl rand -hex 32)",
            cfg.api.token_env,
            t.chars().count()
        )),
        _ => {}
    }
    for sc in cfg.sources.iter().filter(|s| s.enabled && s.kind == "http") {
        let anonymous = sc
            .options
            .get("allow_anonymous")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if anonymous {
            out.push(format!(
                "source {} takes events from anyone (allow_anonymous = true)",
                sc.name
            ));
            continue;
        }
        match sc.options.get("token_secret").and_then(|v| v.as_str()) {
            None => out.push(format!(
                "source {} has no token of its own (token_secret), so its forwarders would need the \
                 admin API token; store one (soc-server secret set <NAME>) and set token_secret",
                sc.name
            )),
            Some(name) => match secrets.get(name).filter(|t| !t.is_empty()) {
                None => out.push(format!("source {}: secret {name} is not set", sc.name)),
                Some(t) if t.chars().count() < MIN_SOURCE_TOKEN => out.push(format!(
                    "source {}: its token ({name}) has {} characters; use at least {MIN_SOURCE_TOKEN}",
                    sc.name,
                    t.chars().count()
                )),
                Some(t) if api_token.is_some_and(|a| a == t) => out.push(format!(
                    "source {}: its token ({name}) is the API token; give forwarders a token of their own",
                    sc.name
                )),
                Some(_) => {}
            },
        }
    }
    if let Some(o) = &cfg.auth.oidc
        && o.insecure_issuer()
    {
        out.push(format!(
            "single sign-on: the issuer {} is plain http, so its keys and tokens can be changed on the way",
            o.issuer
        ));
    }
    out
}

/// Settings that weaken sign-in on a reachable server. Whether they matter
/// depends on what stands in front of it, which cannot be seen from here, so
/// they are logged and stop nothing.
pub fn warnings(cfg: &Config) -> Vec<&'static str> {
    if is_loopback(&cfg.api.listen) {
        return Vec::new();
    }
    let mut out = Vec::new();
    if !cfg.auth.cookie_secure {
        out.push(
            "the API speaks plain HTTP and session cookies are not marked Secure. Put a reverse \
             proxy with TLS in front of it, let only the proxy reach this port, and set [auth] \
             cookie_secure = true",
        );
    }
    if !cfg.auth.require_mfa {
        out.push(
            "multi-factor sign-in is optional ([auth] require_mfa = false), so a stolen password \
             is enough to sign in",
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    struct Map(HashMap<&'static str, &'static str>);

    impl Secrets for Map {
        fn get(&self, name: &str) -> Option<String> {
            self.0.get(name).map(|s| s.to_string())
        }
    }

    fn config(listen: &str, sources: &str) -> Config {
        toml::from_str(&format!("[api]\nlisten = \"{listen}\"\n{sources}")).unwrap()
    }

    const LONG: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn a_plain_http_issuer_is_a_problem_when_exposed() {
        let cfg: Config = toml::from_str(
            "[api]\nlisten = \"0.0.0.0:8080\"\n[auth.oidc]\nissuer = \"http://idp.example\"\n\
             client_id = \"soc\"\nredirect_url = \"https://soc.example/api/v1/auth/oidc/callback\"\n",
        )
        .unwrap();
        let p = problems(&cfg, Some(LONG), true, &Map(HashMap::new()));
        assert!(p.iter().any(|m| m.contains("plain http")), "{p:?}");
    }

    #[test]
    fn weak_sign_in_settings_are_named_when_exposed() {
        let w = |s: &str| warnings(&toml::from_str(s).unwrap()).join("; ");
        let open = "[api]\nlisten = \"0.0.0.0:8080\"\n[auth]\n";
        let all = w(&format!("{open}require_mfa = false"));
        assert!(all.contains("cookie_secure") && all.contains("require_mfa"));
        assert!(w(open).contains("cookie_secure") && !w(open).contains("require_mfa"));
        assert_eq!(w(&format!("{open}cookie_secure = true")), "");
        assert_eq!(w("[auth]\nrequire_mfa = false"), "", "loopback by default");
    }

    #[test]
    fn loopback_addresses_are_told_apart() {
        for l in [
            "127.0.0.1:8080",
            "localhost:8080",
            "[::1]:8080",
            "127.0.0.2:1",
        ] {
            assert!(is_loopback(l), "{l}");
        }
        for l in [
            "0.0.0.0:8080",
            "[::]:8080",
            "10.0.0.5:8080",
            "soc.example:8080",
        ] {
            assert!(!is_loopback(l), "{l}");
        }
    }

    #[test]
    fn a_laptop_setup_is_fine_on_loopback() {
        let cfg = config(
            "127.0.0.1:8080",
            "[[sources]]\nname = \"h\"\ntype = \"http\"\nallow_anonymous = true\n",
        );
        assert!(problems(&cfg, None, false, &Map(HashMap::new())).is_empty());
    }

    #[test]
    fn unsafe_settings_on_a_reachable_server_are_named() {
        let secrets = Map(HashMap::from([
            ("SHORT", "abc"),
            ("GOOD", "0123456789abcdefXYZ"),
        ]));
        let src = "[[sources]]\nname = \"anon\"\ntype = \"http\"\nallow_anonymous = true\n\
                   [[sources]]\nname = \"bare\"\ntype = \"http\"\n\
                   [[sources]]\nname = \"short\"\ntype = \"http\"\ntoken_secret = \"SHORT\"\n\
                   [[sources]]\nname = \"unset\"\ntype = \"http\"\ntoken_secret = \"NOPE\"\n\
                   [[sources]]\nname = \"good\"\ntype = \"http\"\ntoken_secret = \"GOOD\"\n\
                   [[sources]]\nname = \"off\"\ntype = \"http\"\nenabled = false\n";
        let cfg = config("0.0.0.0:8080", src);
        let open = problems(&cfg, None, false, &secrets);
        assert!(open[0].contains("the API is open"), "{open:?}");
        let short = problems(&cfg, Some("short"), true, &secrets);
        assert!(short[0].contains("has 5 characters"), "{short:?}");
        let p = problems(&cfg, Some(LONG), true, &secrets);
        assert_eq!(p.len(), 4, "{p:?}");
        assert!(p[0].contains("anon") && p[0].contains("anyone"));
        assert!(p[1].contains("bare") && p[1].contains("no token of its own"));
        assert!(p[2].contains("short") && p[2].contains("3 characters"));
        assert!(p[3].contains("NOPE is not set"));
        // Users and no token is fine: people sign in.
        let cfg = config("0.0.0.0:8080", "");
        assert!(problems(&cfg, None, true, &secrets).is_empty());
    }

    #[test]
    fn a_source_may_not_reuse_the_api_token() {
        let secrets = Map(HashMap::from([("SAME", LONG)]));
        let cfg = config(
            "0.0.0.0:8080",
            "[[sources]]\nname = \"v\"\ntype = \"http\"\ntoken_secret = \"SAME\"\n",
        );
        let p = problems(&cfg, Some(LONG), true, &secrets);
        assert!(p[0].contains("is the API token"), "{p:?}");
    }
}
