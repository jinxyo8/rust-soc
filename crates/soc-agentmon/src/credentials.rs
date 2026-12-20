//! Credential files (ADR 0047): which paths hold secrets an agent's
//! processes should not read, and which programs read them for a living.
//!
//! A path counts when it contains one of the patterns (`/.aws/credentials`,
//! `/.ssh/id_`, ...) or its file name is `.env` or starts with `.env.`.
//! Public keys (`.pub`) do not count. `[agents] credential_paths` adds
//! patterns. The programs that own a credential (`ssh` reads the SSH key,
//! `aws` the AWS credentials, `git-credential-store` the git ones) are
//! left out by default, so an agent that runs `git push` over SSH is not a
//! credential read; `[agents] credential_readers` changes that list.

/// Parts of a path that make it a credential file.
pub const PATTERNS: &[&str] = &[
    "/.aws/credentials",
    "/.aws/config",
    "/.aws/sso/cache/",
    "/.ssh/id_",
    "/.config/gcloud/credentials",
    "/.config/gcloud/application_default_credentials.json",
    "/.config/gcloud/access_tokens",
    "/.config/gcloud/legacy_credentials/",
    "/.azure/",
    "/.docker/config.json",
    "/.kube/config",
    "/.netrc",
    "/.git-credentials",
    "/.npmrc",
    "/.pypirc",
    "/.config/gh/hosts.yml",
    "/.claude/.credentials.json",
    "/.codex/auth.json",
    "/.gemini/oauth_creds.json",
    "/var/run/secrets/kubernetes.io/serviceaccount/token",
];

/// Programs that read a credential as their job.
pub const READERS: &[&str] = &[
    "ssh",
    "scp",
    "sftp",
    "ssh-add",
    "ssh-agent",
    "ssh-keygen",
    "git-credential-store",
    "git-credential-cache",
    "aws",
    "gcloud",
    "gsutil",
    "bq",
    "kubectl",
    "docker",
    "gh",
];

/// The credential file `path` is, if it is one.
pub fn is_credential(path: &str, extra: &[String]) -> bool {
    let p = path.trim().trim_matches(|c| c == '"' || c == '\'');
    if p.is_empty() || p.ends_with(".pub") {
        return false;
    }
    let name = p.rsplit('/').next().unwrap_or(p);
    let env = name == ".env" || (name.starts_with(".env.") && !name.ends_with(".example"));
    env || PATTERNS
        .iter()
        .copied()
        .chain(extra.iter().map(String::as_str))
        .any(|pat| p.contains(pat))
        // ~/.aws/credentials typed in a command line, before the shell
        // expands it.
        || p.strip_prefix('~').is_some_and(|rest| {
            PATTERNS.iter().any(|pat| rest.starts_with(pat))
        })
}

/// The first credential path a command line names.
pub fn in_command_line(command_line: &str, extra: &[String]) -> Option<String> {
    command_line
        .split(|c: char| c.is_whitespace() || c == '=' || c == '<' || c == '>')
        .find(|t| is_credential(t, extra))
        .map(|t| t.trim_matches(|c| c == '"' || c == '\'').to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_paths() {
        for p in [
            "/home/a/.aws/credentials",
            "/root/.ssh/id_ed25519",
            "/srv/app/.env",
            "/srv/app/.env.production",
            "~/.aws/credentials",
            "/home/a/.config/gcloud/application_default_credentials.json",
            "/var/run/secrets/kubernetes.io/serviceaccount/token",
        ] {
            assert!(is_credential(p, &[]), "{p}");
        }
        for p in [
            "/root/.ssh/id_ed25519.pub",
            "/root/.ssh/known_hosts",
            "/srv/app/.env.example",
            "/srv/app/.envrc",
            "/etc/passwd",
            "",
        ] {
            assert!(!is_credential(p, &[]), "{p}");
        }
        assert!(is_credential("/opt/vault/token", &["/vault/token".into()]));
        assert_eq!(
            in_command_line("cat ~/.aws/credentials", &[]).as_deref(),
            Some("~/.aws/credentials")
        );
        assert_eq!(
            in_command_line("python3 -c x --env-file=/srv/app/.env", &[]).as_deref(),
            Some("/srv/app/.env")
        );
        assert_eq!(in_command_line("ls -la /srv/app", &[]), None);
    }
}
