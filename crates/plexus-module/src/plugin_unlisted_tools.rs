//! The plugin tools a service may leave out of its tool list because the
//! person allowed only a part at sign-in.
//!
//! Only a few services hide such tools, and they don't say so in their answer.
//! Their public source does, so the lists are compiled in.
//! `scripts/plugins/README.md` says how they are made and renewed.

use serde::Deserialize;
use std::{collections::BTreeSet, sync::LazyLock};

const FILES: [&str; 3] = [
    include_str!("plugin_unlisted_tools/hugging-face.json"),
    include_str!("plugin_unlisted_tools/neon.json"),
    include_str!("plugin_unlisted_tools/sentry.json"),
];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct List {
    server: String,
    // Says where a list comes from; only the tests read it.
    #[cfg_attr(not(test), allow(dead_code))]
    source: Source,
    tools: Vec<UnlistedTool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
// Only the tests read it.
#[cfg_attr(not(test), allow(dead_code))]
struct Source {
    repository: String,
    commit: String,
    files: Vec<String>,
}

/// A tool that the service lists only after the person allowed more.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UnlistedTool {
    pub(crate) name: String,
    /// One plain sentence in our own words, never the vendor's text.
    pub(crate) summary: String,
    /// What the person chooses on the service's sign-in page, in the page's
    /// words. One inner list is enough, and all its entries are needed
    /// together, in the order of the page. Empty if the page has no known
    /// choice; then `scopes` alone says what the sign-in lacks.
    pub(crate) allow: Vec<Vec<String>>,
    /// The OAuth permissions that the new sign-in asks for, at least one.
    /// Where `allow` has choices, these alone don't make the tool appear.
    pub(crate) scopes: Vec<String>,
}

impl UnlistedTool {
    /// What is missing for this tool, as every card, reply and event says it:
    /// `Branches + Read and write` for choices needed together, and
    /// `Seer or Triage Issues` for choices of which one is enough. Without
    /// known page words these are the names of the permissions.
    pub(crate) fn missing_words(&self) -> String {
        if self.allow.is_empty() {
            return self.scopes.join(" + ");
        }
        let choices: Vec<_> = self
            .allow
            .iter()
            .map(|together| together.join(" + "))
            .collect();
        choices.join(" or ")
    }

    /// The sets of choices, or of permissions where the page has no known
    /// choices, of which each alone makes the service list the tool.
    fn ways(&self) -> &[Vec<String>] {
        if self.allow.is_empty() {
            std::slice::from_ref(&self.scopes)
        } else {
            &self.allow
        }
    }
}

/// Those of `tools` that more access would bring, judged by the names that the
/// service lists now.
///
/// A listed tool proves that the person allowed one of its ways, even if nobody
/// can tell which. If a missing tool needs no more than that, whichever way it
/// was, the service renamed or removed it after our list was made: asking the
/// person for it would lead to a sign-in that changes nothing.
pub(crate) fn hidden_by_access<'tools>(
    tools: &'tools [UnlistedTool],
    listed: &BTreeSet<String>,
) -> Vec<&'tools UnlistedTool> {
    let listed_ways: Vec<&[Vec<String>]> = tools
        .iter()
        .filter(|tool| listed.contains(&tool.name))
        .map(UnlistedTool::ways)
        .collect();
    // What the only way to a listed tool needs was allowed for certain.
    let allowed: BTreeSet<&String> = listed_ways
        .iter()
        .filter_map(|ways| match ways {
            [only] => Some(only),
            _ => None,
        })
        .flatten()
        .collect();
    let gone = |tool: &UnlistedTool| {
        listed_ways.iter().any(|ways| {
            ways.iter().all(|made| {
                tool.ways().iter().any(|way| {
                    way.iter()
                        .all(|need| allowed.contains(need) || made.contains(need))
                })
            })
        })
    };
    tools
        .iter()
        .filter(|tool| !listed.contains(&tool.name) && !gone(tool))
        .collect()
}

static LISTS: LazyLock<Vec<List>> = LazyLock::new(|| {
    FILES
        .iter()
        .map(|file| serde_json::from_str(file).expect("the tests parse every compiled-in list"))
        .collect()
});

/// The tools that may be hidden at exactly this server address, sorted by
/// name. Any other spelling of the address gets none, because the lists were
/// reviewed only for the address in our own signed plugin.
pub(crate) fn unlisted_tools(server: &str) -> &'static [UnlistedTool] {
    LISTS
        .iter()
        .find(|list| list.server == server)
        .map_or(&[], |list| &list.tools)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use std::{fs, path::PathBuf};

    fn repository() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    /// Every list file with its plugin slug, read from the folder so that a
    /// file missing from `FILES` is noticed.
    fn files() -> Vec<(String, String)> {
        let folder = repository().join("crates/plexus-module/src/plugin_unlisted_tools");
        let mut files: Vec<_> = fs::read_dir(folder)
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                assert_eq!(path.extension().unwrap(), "json", "{path:?}");
                let slug = path.file_stem().unwrap().to_str().unwrap().to_owned();
                (slug, fs::read_to_string(path).unwrap())
            })
            .collect();
        files.sort();
        files
    }

    fn distinct(values: &[String]) -> bool {
        values.iter().collect::<BTreeSet<_>>().len() == values.len()
    }

    #[test]
    fn every_list_in_the_folder_is_compiled_in() {
        let contents: Vec<_> = files().into_iter().map(|(_, content)| content).collect();
        assert_eq!(contents, FILES);
    }

    #[test]
    fn lists_are_for_the_address_of_the_plugin_they_are_named_after() {
        for (slug, content) in files() {
            let list: List = serde_json::from_str(&content).unwrap();
            let manifest = repository().join("plugins").join(&slug).join("mcp.json");
            let manifest: Value =
                serde_json::from_str(&fs::read_to_string(manifest).unwrap()).unwrap();
            let servers = manifest["mcpServers"].as_object().unwrap();
            assert_eq!(servers.len(), 1, "{slug}");
            assert_eq!(
                servers.values().next().unwrap()["url"],
                list.server,
                "{slug}"
            );
        }
    }

    #[test]
    fn lists_are_bounded_sorted_and_complete() {
        for (slug, content) in files() {
            assert!(content.len() <= 64 * 1024, "{slug}: {}", content.len());
            let list: List = serde_json::from_str(&content).unwrap();
            assert!(list.source.repository.starts_with("https://"), "{slug}");
            assert!(
                list.source.commit.len() == 40
                    && list
                        .source
                        .commit
                        .bytes()
                        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')),
                "{slug}"
            );
            assert!(!list.source.files.is_empty(), "{slug}");
            assert!((1..=200).contains(&list.tools.len()), "{slug}");
            assert!(
                list.tools
                    .windows(2)
                    .all(|pair| pair[0].name < pair[1].name),
                "{slug}: sorted by name without duplicates"
            );
            for tool in &list.tools {
                let at = format!("{slug}: {}", tool.name);
                assert!(!tool.name.is_empty() && tool.name.len() <= 64, "{at}");
                assert!(
                    tool.name
                        .bytes()
                        .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_')),
                    "{at}"
                );
                assert!(tool.summary.chars().count() <= 120, "{at}");
                assert!(tool.summary.ends_with('.'), "{at}");
                assert!(!tool.summary.chars().any(char::is_control), "{at}");
                assert!(!tool.scopes.is_empty(), "{at}: nothing to ask for");
                for together in &tool.allow {
                    assert!(!together.is_empty() && distinct(together), "{at}");
                    assert!(
                        together.iter().all(|choice| !choice.trim().is_empty()),
                        "{at}"
                    );
                }
                assert!(distinct(&tool.scopes), "{at}");
                assert!(tool.scopes.iter().all(|scope| !scope.is_empty()), "{at}");
            }
        }
    }

    fn hidden(server: &str, listed: &[&str]) -> BTreeSet<String> {
        let listed = listed.iter().map(|name| (*name).to_owned()).collect();
        let hidden = hidden_by_access(unlisted_tools(server), &listed);
        hidden.iter().map(|tool| tool.name.clone()).collect()
    }

    #[test]
    fn a_tool_missing_beside_others_of_the_same_choice_is_gone_and_not_hidden() {
        const SENTRY: &str = "https://mcp.sentry.dev/mcp";
        // Three choices lead to `search_issues`, so nobody knows which one was
        // made. Each of them leads to `get_issue_details`, too.
        let any = hidden(SENTRY, &["search_issues"]);
        for gone in ["search_issues", "get_issue_details"] {
            assert!(!any.contains(gone), "{gone}");
        }
        // "Seer" may have been the choice, and it leads to none of these.
        for unsure in ["update_issue", "get_issue_activity", "find_teams"] {
            assert!(any.contains(unsure), "{unsure}");
        }
        // Two of the three choices lead to `get_issue_activity`, and both of
        // them to `get_issue_details`.
        let fewer = hidden(SENTRY, &["get_issue_activity"]);
        assert!(!fewer.contains("get_issue_details"));
        assert!(fewer.contains("get_replay_details"));

        // Only "Triage Issues" leads to `update_issue`.
        let triage = hidden(SENTRY, &["search_issues", "update_issue"]);
        for gone in ["add_issue_note", "get_issue_details"] {
            assert!(!triage.contains(gone), "{gone}");
        }
        assert!(triage.contains("create_alert_rule"), "another choice");
    }

    #[test]
    fn choices_needed_together_are_proven_one_by_one() {
        const NEON: &str = "https://mcp.neon.tech/mcp";
        // "Projects" alone, and "Branches" with "Read and write".
        assert!(hidden(NEON, &["describe_project"]).contains("create_branch"));
        let both = hidden(NEON, &["describe_project", "create_branch"]);
        assert!(!both.contains("delete_branch"));
        assert!(
            !both.contains("update_project"),
            "Projects and Read and write"
        );
        assert!(both.contains("delete_function"), "Functions wasn't allowed");
    }

    #[test]
    fn without_known_choices_the_permissions_decide() {
        const HUGGING_FACE: &str = "https://huggingface.co/mcp?login";
        let jobs = hidden(HUGGING_FACE, &["hf_jobs"]);
        assert!(!jobs.contains("hf_sandbox"));
        assert!(jobs.contains("create_repo"));
    }

    /// Agent Coordination takes only such texts in its event, and a renewed
    /// list must not break that.
    #[test]
    fn words_for_what_is_missing_are_plain_text_everywhere() {
        let mut checked = 0;
        for (slug, content) in files() {
            let list: List = serde_json::from_str(&content).unwrap();
            for tool in &list.tools {
                let words = tool.missing_words();
                let at = format!("{slug}: {}: {words}", tool.name);
                assert!(
                    words.bytes().all(|byte| (b' '..=b'~').contains(&byte)),
                    "{at}"
                );
                assert!(!words.contains(['"', '\'', '\\', '`']), "{at}");
                assert!(words.split(' ').all(|word| !word.is_empty()), "{at}");
                assert!(words.len() <= 160, "{at}");
                checked += 1;
            }
        }
        assert!(checked > 200, "{checked}");
    }

    #[test]
    fn only_the_exact_address_has_tools() {
        let tool = unlisted_tools("https://mcp.sentry.dev/mcp")
            .iter()
            .find(|tool| tool.name == "create_alert_rule")
            .unwrap();
        assert_eq!(tool.summary, "Create an alert rule.");
        assert_eq!(tool.allow, [["Manage Projects & Teams"]]);
        assert_eq!(tool.scopes, ["org:read", "alerts:write"]);
        assert!(!unlisted_tools("https://huggingface.co/mcp?login").is_empty());

        for other in [
            "",
            "https://mcp.sentry.dev",
            "https://mcp.sentry.dev/mcp/",
            "https://mcp.sentry.dev/mcp/acme",
            "https://mcp.sentry.dev/mcp?experimental=1",
            "https://MCP.sentry.dev/mcp",
            "http://mcp.sentry.dev/mcp",
            "https://huggingface.co/mcp",
        ] {
            assert!(unlisted_tools(other).is_empty(), "{other}");
        }
    }

    #[test]
    fn choices_say_what_is_needed_together_and_what_instead() {
        let find = |server, name| {
            unlisted_tools(server)
                .iter()
                .find(|tool| tool.name == name)
                .unwrap()
        };
        let neon = find("https://mcp.neon.tech/mcp", "create_branch");
        assert_eq!(neon.allow, [["Branches", "Read and write"]]);
        assert_eq!(neon.missing_words(), "Branches + Read and write");
        let sentry = find("https://mcp.sentry.dev/mcp", "get_issue_activity");
        assert_eq!(
            sentry.allow,
            [["Inspect Issues & Events"], ["Triage Issues"]]
        );
        assert_eq!(
            sentry.missing_words(),
            "Inspect Issues & Events or Triage Issues"
        );
        let hugging_face = find("https://huggingface.co/mcp?login", "hf_jobs");
        assert!(hugging_face.allow.is_empty());
        assert_eq!(hugging_face.scopes, ["jobs"]);
        assert_eq!(hugging_face.missing_words(), "jobs");
    }
}
