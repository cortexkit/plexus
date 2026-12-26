use super::*;
use crate::storage::github_bot_reads_store::BotReadAdmission;
use std::collections::BTreeSet;

const PAGE_SIZE: usize = 30; // GitHub's default for GET /search/issues.

pub(super) fn reserve_read(store: &PlexusStore, handle: &str) -> Result<(), ReadError> {
    match store
        .reserve_github_bot_read(handle, 1, crate::storage::now_ms())
        .map_err(|_| ReadError::Denied(Denial::StoreFailure))?
    {
        BotReadAdmission::Reserved => Ok(()),
        BotReadAdmission::Exhausted { retry_after_ms } => {
            Err(ReadError::BudgetExhausted { retry_after_ms })
        }
    }
}

pub(super) fn read(
    resolved: &ResolvedRepositories,
    terms: &str,
    mut invoke: impl FnMut(&str, String) -> Result<Value, ReadError>,
) -> Result<Value, ReadError> {
    let query = |leg: &ResolvedRepositories, terms: &str| {
        resolver::search_query(leg, terms)
            .map_err(|reason| ReadError::Denied(Denial::Resolver(reason)))
    };
    let mut seen = BTreeSet::new();
    let repositories: Vec<_> = resolved
        .repositories
        .iter()
        .filter(|repo| seen.insert(*repo))
        .collect();
    if let [repository] = repositories.as_slice() {
        // A single repository can keep GitHub's own ranking and reply semantics.
        let leg = single_repository(resolved, repository);
        let mut response = invoke(repository, query(&leg, terms)?)?;
        let items = response_items(&mut response)?;
        resolver::filter_search_results(&leg, items).map_err(|_| ReadError::InvalidResponse)?;
        response["total_count"] = json!(items.len());
        response["incomplete_results"] = json!(true);
        response["incomplete"] = json!(true);
        return Ok(response);
    }

    let explicit = Sort::from_terms(terms)?;
    let terms = if explicit.is_none() {
        format!("{} sort:created-desc", terms.trim())
            .trim()
            .to_owned()
    } else {
        terms.to_owned()
    };
    let sort = explicit.unwrap_or(Sort {
        field: SortField::Created,
        ascending: false,
    });
    let mut ranked = Vec::new();
    let mut incomplete = false;
    for repository in repositories {
        let leg = single_repository(resolved, repository);
        let mut response = invoke(repository, query(&leg, &terms)?)?;
        let count = response["total_count"]
            .as_u64()
            .ok_or(ReadError::InvalidResponse)?;
        incomplete |= response["incomplete_results"]
            .as_bool()
            .ok_or(ReadError::InvalidResponse)?;
        let items = response_items(&mut response)?;
        incomplete |= count > items.len() as u64;
        let len = items.len();
        resolver::filter_search_results(&leg, items).map_err(|_| ReadError::InvalidResponse)?;
        incomplete |= items.len() < len;
        for item in std::mem::take(items) {
            let id = item["id"].as_u64().ok_or(ReadError::InvalidResponse)?;
            ranked.push((sort.key(&item)?, id, item));
        }
    }
    // Merge the first page from each repository. GitHub does not order ties by
    // issue ID for us, so a tie split at a repository's cutoff can differ from
    // a merged page built from every hit.
    ranked.sort_by(|(left, left_id, _), (right, right_id, _)| {
        let primary = left.cmp(right);
        let primary = if sort.ascending {
            primary
        } else {
            primary.reverse()
        };
        primary.then_with(|| right_id.cmp(left_id))
    });
    let mut ids = BTreeSet::new();
    let mut items: Vec<_> = ranked
        .into_iter()
        .filter_map(|(_, id, item)| ids.insert(id).then_some(item))
        .collect();
    incomplete |= items.len() > PAGE_SIZE;
    items.truncate(PAGE_SIZE);
    Ok(json!({"total_count":items.len(), "items":items,
        "incomplete_results":incomplete, "incomplete":incomplete}))
}

fn single_repository(resolved: &ResolvedRepositories, repository: &str) -> ResolvedRepositories {
    ResolvedRepositories {
        repositories: vec![repository.to_owned()],
        binding: resolved.binding.clone(),
    }
}

fn response_items(response: &mut Value) -> Result<&mut Vec<Value>, ReadError> {
    response
        .get_mut("items")
        .and_then(Value::as_array_mut)
        .ok_or(ReadError::InvalidResponse)
}

struct Sort {
    field: SortField,
    ascending: bool,
}

enum SortField {
    Created,
    Updated,
    Comments,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum SortKey {
    Date(i64),
    Count(u64),
}

impl Sort {
    fn from_terms(terms: &str) -> Result<Option<Self>, ReadError> {
        let unsupported = || {
            ReadError::Denied(Denial::Resolver(ResolverDenial::RequestFieldForbidden {
                field: "sort".into(),
            }))
        };
        let mut selected = None;
        let mut quoted = false;
        let mut escaped = false;
        // A literal in a quoted search phrase is not a sort qualifier.
        for word in terms.split(|ch: char| {
            if escaped {
                escaped = false;
                return false;
            }
            if quoted && ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                quoted = !quoted;
            }
            !quoted && ch.is_whitespace()
        }) {
            let word = word.to_ascii_lowercase();
            if word.starts_with("-sort:") {
                return Err(unsupported());
            }
            if let Some(value) = word.strip_prefix("sort:") {
                let (field, order) = value.split_once('-').unwrap_or((value, "desc"));
                let field = match field {
                    "created" => SortField::Created,
                    "updated" => SortField::Updated,
                    "comments" => SortField::Comments,
                    _ => return Err(unsupported()),
                };
                if selected.is_some() || !matches!(order, "asc" | "desc") {
                    return Err(unsupported());
                }
                selected = Some(Self {
                    field,
                    ascending: order == "asc",
                });
            }
        }
        Ok(selected)
    }

    fn key(&self, item: &Value) -> Result<SortKey, ReadError> {
        let field = match self.field {
            SortField::Created => "created_at",
            SortField::Updated => "updated_at",
            SortField::Comments => {
                return item["comments"]
                    .as_u64()
                    .map(SortKey::Count)
                    .ok_or(ReadError::InvalidResponse)
            }
        };
        item[field]
            .as_str()
            .and_then(crate::poller::iso8601::parse_to_millis)
            .map(SortKey::Date)
            .ok_or(ReadError::InvalidResponse)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn selection() -> ResolvedRepositories {
        ResolvedRepositories {
            repositories: vec!["o/a".into(), "o/b".into()],
            binding: Binding {
                app_handle_id: "app".into(),
                connection_id: "connection".into(),
            },
        }
    }

    /// One hit with the members of GitHub's documented reply to
    /// `GET /search/issues`. `repository` is optional there and left out.
    fn hit(repo: &str, id: u64) -> Value {
        let address = format!("https://api.github.com/repos/{repo}");
        json!({
            "url": format!("{address}/issues/{id}"),
            "repository_url": address,
            "labels_url": format!("{address}/issues/{id}/labels{{/name}}"),
            "comments_url": format!("{address}/issues/{id}/comments"),
            "events_url": format!("{address}/issues/{id}/events"),
            "html_url": format!("https://github.com/{repo}/issues/{id}"),
            "id": id,
            "node_id": format!("I_{id}"),
            "number": id,
            "title": "Line Number Indexes Beyond 20 Not Displayed",
            "user": {"login": "Nick3C", "id": 90254, "type": "User", "site_admin": false},
            "labels": [{"id": 4, "name": "bug", "color": "ff0000"}],
            "state": "open",
            "assignee": null,
            "milestone": null,
            "comments": (id + 20) % 40,
            "created_at": format!("2026-10-12T00:00:{id:02}Z"),
            "updated_at": format!("2026-10-13T00:00:{:02}Z", 41 - id),
            "closed_at": null,
            "body": "...",
            "score": 1.0,
            "locked": false,
            "author_association": "COLLABORATOR",
        })
    }

    fn page(items: Vec<Value>) -> Value {
        json!({"total_count":items.len(),"incomplete_results":false,"items":items})
    }

    fn one_repository() -> ResolvedRepositories {
        single_repository(&selection(), "o/a")
    }

    #[test]
    fn keeps_hits_that_name_their_repository_only_by_its_address() {
        let single = read(&one_repository(), "bug", |_, _| {
            Ok(page(vec![hit("O/A", 1), hit("o/unselected", 2)]))
        })
        .unwrap();
        assert_eq!(single["total_count"], 1);
        assert_eq!(single["items"], json!([hit("O/A", 1)]));

        let merged = read(&selection(), "bug", |repo, _| {
            Ok(page(vec![hit(repo, if repo == "o/a" { 1 } else { 2 })]))
        })
        .unwrap();
        assert_eq!(merged["items"], json!([hit("o/b", 2), hit("o/a", 1)]));
    }

    #[test]
    fn a_hit_without_a_clear_repository_makes_the_reply_invalid() {
        let changed = |change: &dyn Fn(&mut Value)| {
            let mut hit = hit("o/a", 1);
            change(&mut hit);
            hit
        };
        for unreadable in [
            changed(&|hit| {
                hit.as_object_mut().unwrap().remove("repository_url");
            }),
            changed(&|hit| hit["repository_url"] = Value::Null),
            changed(&|hit| hit["repository_url"] = json!("o/a")),
            changed(&|hit| hit["repository_url"] = json!("https://github.com/o/a")),
            changed(&|hit| hit["repository_url"] = json!("https://api.github.com/repos/o")),
            changed(&|hit| hit["repository_url"] = json!("https://api.github.com/repos/o/a/x")),
            changed(&|hit| hit["repository_url"] = json!("https://api.github.com/repos/o/a?x=1")),
            changed(&|hit| hit["repository"] = json!({"full_name":"o/b"})),
        ] {
            for resolved in [one_repository(), selection()] {
                assert_eq!(
                    read(&resolved, "bug", |_, _| Ok(page(vec![
                        hit("o/a", 2),
                        unreadable.clone()
                    ]))),
                    Err(ReadError::InvalidResponse),
                    "{unreadable}"
                );
            }
        }
        let agreeing = changed(&|hit| hit["repository"] = json!({"full_name":"O/A"}));
        let reply = read(&one_repository(), "bug", |_, _| {
            Ok(page(vec![agreeing.clone()]))
        })
        .unwrap();
        assert_eq!(reply["items"], json!([agreeing]));
    }

    #[test]
    fn permits_mergeable_sorts_and_caps_the_combined_first_page() {
        for (qualifier, expected_first, expected_last) in [
            ("sort:comments-asc", 20, 9),
            ("sort:updated", 1, 30),
            ("sort:created-asc", 1, 30),
        ] {
            let terms = format!("\"literal sort:stars\" {qualifier}");
            let merged = read(&selection(), &terms, |repo, query| {
                assert_eq!(query, format!("{terms} repo:{repo}"));
                let ids = if repo == "o/a" { 1..=20 } else { 21..=40 };
                let items: Vec<_> = ids.map(|id| hit(repo, id)).collect();
                Ok(json!({"total_count":20,"incomplete_results":false,"items":items}))
            })
            .unwrap();
            assert_eq!(merged["total_count"], 30);
            assert_eq!(merged["items"][0]["id"], expected_first);
            assert_eq!(merged["items"][29]["id"], expected_last);
            assert_eq!(merged["incomplete"], true);
        }
    }

    #[test]
    fn refuses_unsupported_and_ambiguous_sorts_before_dispatch() {
        for terms in [
            "sort:reactions",
            "sort:updated-all",
            "-sort:comments",
            "sort:created sort:updated",
        ] {
            assert_eq!(
                read(&selection(), terms, |_, _| panic!("must not dispatch")),
                Err(ReadError::Denied(Denial::Resolver(
                    ResolverDenial::RequestFieldForbidden {
                        field: "sort".into()
                    }
                )))
            );
        }
    }
}
