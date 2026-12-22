//! Keep source lookups off the paid web-search backend without blocking prose searches.

use super::WebSearchQuery;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum CodeLookup {
    GithubRepository,
    RawGithub,
    GistGithub,
    DocsRs,
    CratesIo,
    LibRs,
    PkgGoDev,
    NpmPackage,
    PypiProject,
    HexToken,
}

pub(super) fn classify(query: &WebSearchQuery) -> Option<CodeLookup> {
    query
        .include_domains
        .iter()
        .find_map(|domain| code_target(domain))
        .or_else(|| query.query.split(query_separator).find_map(query_target))
        .or_else(|| hex_token(&query.query).then_some(CodeLookup::HexToken))
}

/// The sentence that tells the caller which call to make instead, when the
/// query itself says it: a `site:` filter on one GitHub repository. With a
/// phrase in straight double quotes it is a ready `github_code_search` call,
/// with the first phrase as the query; for a bare repository it points at the
/// GitHub command line, `gh`.
///
/// A secret pasted into the query is never repeated.
pub(super) fn next_step(query: &str) -> Option<String> {
    let (phrases, outside) = quoted_phrases(query);
    let (repo, bare) = outside
        .iter()
        .find_map(|text| text.split(query_separator).find_map(site_repository))?;
    let Some(phrase) = phrases.first() else {
        return bare.then(|| "For its issues, pull requests or README, use gh.".to_owned());
    };
    // The same check that redacts credentials from the stored query.
    let holds_a_secret = |text: &str| crate::secret_input::redact_secret_shaped_words(text).1;
    if holds_a_secret(phrase) || holds_a_secret(&repo) {
        return None;
    }
    Some(format!(
        "Call github_code_search with {}",
        serde_json::json!({"query": phrase, "repo": repo})
    ))
}

/// The non-blank phrases of `query` in straight double quotes, and the text
/// outside them. A quote that never closes starts no phrase.
fn quoted_phrases(query: &str) -> (Vec<&str>, Vec<&str>) {
    let parts: Vec<&str> = query.split('"').collect();
    let (mut phrases, mut outside) = (Vec::new(), Vec::new());
    for (index, part) in parts.iter().enumerate() {
        if index % 2 == 0 || index + 1 == parts.len() {
            outside.push(*part);
        } else if !part.trim().is_empty() {
            phrases.push(part.trim());
        }
    }
    (phrases, outside)
}

/// The `owner/repo` that a `site:github.com/owner/repo...` filter names, and
/// whether the filter stops there instead of naming a path in the repository.
fn site_repository(value: &str) -> Option<(String, bool)> {
    let is_site_filter = value
        .get(..5)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("site:"));
    if !is_site_filter || code_target(value) != Some(CodeLookup::GithubRepository) {
        return None;
    }
    let value = &value[5..];
    let value = value.split_once("://").map_or(value, |(_, rest)| rest);
    let path = value.split_once('/')?.1.split(['?', '#']).next()?;
    let mut segments = path.trim_end_matches('/').split('/');
    let (owner, repo) = (segments.next()?, segments.next()?);
    let is_name = |name: &str| {
        name.bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    };
    (is_name(owner) && is_name(repo))
        .then(|| (format!("{owner}/{repo}"), segments.next().is_none()))
}

fn query_separator(character: char) -> bool {
    character.is_whitespace()
        || matches!(
            character,
            '\'' | '"' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | ',' | ';'
        )
}

fn query_target(value: &str) -> Option<CodeLookup> {
    let explicit_target = value
        .get(..5)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("site:"))
        || value
            .get(..7)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"))
        || value
            .get(..8)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"));
    // A bare host in prose is not a URL target; a scheme-less URL must name a path.
    if !explicit_target
        && !value
            .split_once('/')
            .is_some_and(|(_, path)| !path.is_empty())
    {
        return None;
    }
    code_target(value)
}

fn code_target(value: &str) -> Option<CodeLookup> {
    let value = if value
        .get(..5)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("site:"))
    {
        &value[5..]
    } else {
        value
    };
    let value = if value
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
    {
        &value[8..]
    } else if value
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"))
    {
        &value[7..]
    } else {
        value
    };
    let (host, suffix) = value.split_once('/').unwrap_or((value, ""));
    let host = host.split(['?', '#']).next().unwrap_or_default();
    let host = host.rsplit('@').next().unwrap_or_default();
    let host = host.split(':').next().unwrap_or_default();
    let host = host.to_ascii_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host);
    let path = suffix.split(['?', '#']).next().unwrap_or_default();
    match host {
        "github.com" => {
            let mut segments = path.trim_end_matches('/').split('/');
            let owner = segments.next().unwrap_or_default();
            let repo = segments.next().unwrap_or_default();
            if owner.is_empty() || repo.is_empty() {
                return None;
            }
            match segments.next() {
                None | Some("blob" | "tree" | "raw" | "commit" | "commits" | "compare") => {
                    Some(CodeLookup::GithubRepository)
                }
                // Discussions and release notes remain web-search material, not source lookups.
                Some(_) => None,
            }
        }
        "raw.githubusercontent.com" => Some(CodeLookup::RawGithub),
        "gist.github.com" | "gist.githubusercontent.com" => Some(CodeLookup::GistGithub),
        "docs.rs" => Some(CodeLookup::DocsRs),
        "crates.io" => Some(CodeLookup::CratesIo),
        "lib.rs" => Some(CodeLookup::LibRs),
        "pkg.go.dev" => Some(CodeLookup::PkgGoDev),
        "npmjs.com" if path.starts_with("package/") => Some(CodeLookup::NpmPackage),
        "pypi.org" if path.starts_with("project/") => Some(CodeLookup::PypiProject),
        _ => None,
    }
}

fn hex_token(query: &str) -> bool {
    // Split on non-hex characters, so a 40-character substring of a longer hash cannot match.
    query
        .split(|character: char| !character.is_ascii_hexdigit())
        .any(|token| {
            // A token written right after `0x` is a hex literal such as an
            // Ethereum address. Git never writes a commit SHA that way, so
            // it is not a source lookup.
            let start = token.as_ptr() as usize - query.as_ptr() as usize;
            let literal = query[..start].ends_with("0x") || query[..start].ends_with("0X");
            matches!(token.len(), 40 | 64) && !literal
        })
}

#[cfg(test)]
mod tests;

#[cfg(test)]
#[test]
fn url_authorities_cannot_bypass_code_lookup() {
    for target in [
        "https://github.com:443/owner/repo",
        "user@github.com/owner/repo",
        "https://user:pass@github.com:443/owner/repo",
    ] {
        assert_eq!(
            code_target(target),
            Some(CodeLookup::GithubRepository),
            "URL authority must resolve the code host"
        );
    }
    assert_eq!(
        code_target("https://github.com@evil.example/owner/repo"),
        None
    );
}
