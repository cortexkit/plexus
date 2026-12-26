//! The projects that a GitHub watch or an event belongs to. A repository can be
//! in several projects of the same person.
//!
//! One project is the label. It stands in the column that was there first
//! (`project_id`, or `project` for an event), so an older version still reads
//! it. The others are beside it in `other_projects`: a sorted JSON list, or NULL
//! when there is none.

use std::collections::BTreeSet;

/// Every project of a watch: the one on its label, and the others.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WatchProjects {
    label: String,
    others: Vec<String>,
}

impl WatchProjects {
    /// All `projects`, with `label` on the label if it is one of them. Otherwise
    /// the first in alphabetical order is the label. `None` without a project.
    pub(crate) fn with_label(label: Option<&str>, projects: &BTreeSet<String>) -> Option<Self> {
        let label = label
            .filter(|label| projects.contains(*label))
            .or_else(|| projects.first().map(String::as_str))?;
        Some(Self {
            label: label.to_owned(),
            others: projects
                .iter()
                .filter(|project| *project != label)
                .cloned()
                .collect(),
        })
    }

    /// `others` as [`from_column`] gives them for this label.
    pub(super) fn new(label: String, others: Vec<String>) -> Self {
        Self { label, others }
    }

    pub(crate) fn label(&self) -> &str {
        &self.label
    }

    pub(crate) fn others(&self) -> &[String] {
        &self.others
    }

    pub(super) fn all(&self) -> BTreeSet<String> {
        let mut all: BTreeSet<String> = self.others.iter().cloned().collect();
        all.insert(self.label.clone());
        all
    }
}

/// One project alone.
impl From<&str> for WatchProjects {
    fn from(project: &str) -> Self {
        Self::new(project.to_owned(), Vec::new())
    }
}

/// What the column `other_projects` holds for these projects.
pub(super) fn to_column(others: &[String]) -> Option<String> {
    (!others.is_empty()).then(|| serde_json::json!(others).to_string())
}

/// The other projects beside `label`, from the column `other_projects`.
///
/// An older version changes the label and leaves the column as it is, so the
/// label can also be in the list. A blank name is no project, and one with
/// control characters fits into no header of a notice.
pub(super) fn from_column(label: Option<&str>, column: Option<String>) -> Vec<String> {
    let (Some(label), Some(column)) = (label, column) else {
        return Vec::new();
    };
    let others: BTreeSet<String> = serde_json::from_str(&column).unwrap_or_default();
    others
        .into_iter()
        .filter(|project| {
            project != label && !project.trim().is_empty() && !project.chars().any(char::is_control)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(projects: &[&str]) -> BTreeSet<String> {
        projects.iter().map(|project| project.to_string()).collect()
    }

    #[test]
    fn a_label_stays_while_its_project_is_there() {
        let projects = WatchProjects::with_label(Some("cedar"), &set(&["birch", "cedar"])).unwrap();
        assert_eq!(projects.label(), "cedar");
        assert_eq!(projects.others(), ["birch"]);
        for gone in [None, Some("alder")] {
            let projects = WatchProjects::with_label(gone, &set(&["cedar", "birch"])).unwrap();
            assert_eq!(projects.label(), "birch");
            assert_eq!(projects.others(), ["cedar"]);
        }
        assert_eq!(WatchProjects::with_label(Some("cedar"), &set(&[])), None);
        assert_eq!(WatchProjects::from("cedar").all(), set(&["cedar"]));
    }

    #[test]
    fn the_column_holds_a_sorted_list_or_nothing() {
        let projects =
            WatchProjects::with_label(Some("cedar"), &set(&["elm", "cedar", "birch"])).unwrap();
        let column = to_column(projects.others());
        assert_eq!(column.as_deref(), Some(r#"["birch","elm"]"#));
        assert_eq!(from_column(Some("cedar"), column.clone()), ["birch", "elm"]);
        assert_eq!(to_column(&[]), None);

        // An older version moved the label to one of the others.
        assert_eq!(from_column(Some("elm"), column.clone()), ["birch"]);
        assert!(from_column(None, column).is_empty());
        assert!(from_column(Some("cedar"), None).is_empty());
        for unusable in ["nonsense", "{}", r#"[" ","a\nb"]"#] {
            assert!(from_column(Some("cedar"), Some(unusable.into())).is_empty());
        }
    }
}
