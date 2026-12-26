//! Which notices announce one stored event.
//!
//! The header `project` holds one project, and automations filter by it. So an
//! event whose repository is in several projects of the person is announced once
//! for each of them, with the same subject and the same digest.
//!
//! The first notice, for the project on the label, is the one that an event of a
//! single project has. A reader takes the event's key from its message id in
//! version 1, and checks the id against the header `event_key` in version 2, so
//! nothing about it may differ.
//!
//! The other projects are announced in version 2 only, with the project behind
//! the message id, because the bus delivers an id only once. An Automations
//! that doesn't know this form ignores such a notice there. In version 1 it
//! would take the longer id for the key of another event, start a second run
//! and see it fail, because there is no such event.

use std::collections::BTreeMap;

use plexus_core::event_key::V2_EVENT_KEY_HEADER as EVENT_KEY;

/// One message on the bus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Notice {
    pub id: String,
    pub headers: BTreeMap<String, String>,
}

/// The notices of the event with this key: at least one, always in the same
/// order and with the same ids. `labels` are the headers for the project on the
/// label.
pub(super) fn notices_of(
    event_key: &str,
    version: u8,
    mut labels: BTreeMap<String, String>,
    other_projects: &[String],
) -> Vec<Notice> {
    // JetStream deduplicates ids across the whole stream, not per subject.
    let id = if version == 2 {
        labels.insert(EVENT_KEY.into(), event_key.into());
        format!("{event_key}.v2")
    } else {
        event_key.into()
    };
    let others: Vec<Notice> = other_projects
        .iter()
        .filter(|_| version == 2 && labels.contains_key("project"))
        .map(|project| {
            let mut headers = labels.clone();
            headers.insert("project".into(), project.clone());
            Notice {
                id: format!("{id}.{project}"),
                headers,
            }
        })
        .collect();
    let mut notices = vec![Notice {
        id,
        headers: labels,
    }];
    notices.extend(others);
    notices
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
        entries
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect()
    }

    #[test]
    fn the_labels_notice_is_the_same_with_and_without_other_projects() {
        let labels = map(&[("kind", "github_issue_changed"), ("project", "cedar")]);
        for (version, id, first) in [
            (1, "key", labels.clone()),
            (2, "key.v2", {
                let mut first = labels.clone();
                first.insert("event_key".into(), "key".into());
                first
            }),
        ] {
            let alone = notices_of("key", version, labels.clone(), &[]);
            assert_eq!(
                alone,
                [Notice {
                    id: id.into(),
                    headers: first,
                }]
            );
            let others = ["birch".to_owned(), "elm".to_owned()];
            let all = notices_of("key", version, labels.clone(), &others);
            assert_eq!(all[0], alone[0]);
            let named: Vec<_> = all[1..]
                .iter()
                .map(|notice| (notice.id.as_str(), notice.headers["project"].as_str()))
                .collect();
            match version {
                1 => assert!(named.is_empty(), "{named:?}"),
                _ => assert_eq!(named, [("key.v2.birch", "birch"), ("key.v2.elm", "elm")]),
            }
            for mut notice in all.into_iter().skip(1) {
                notice.headers.insert("project".into(), "cedar".into());
                assert_eq!(notice.headers, alone[0].headers, "only the project differs");
            }
        }
    }

    #[test]
    fn an_event_without_a_project_has_one_notice() {
        let labels = map(&[("kind", "github_issue_changed")]);
        assert_eq!(notices_of("key", 2, labels, &["birch".into()]).len(), 1);
    }
}
