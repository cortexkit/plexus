//! Closed model arguments and their grep.app spelling.

use serde_json::{json, Map, Value};

use super::reply::MAX_MATCHES;
use super::CodeSearchRefusal;
use crate::web_search::query::clamped_count;

const MAX_FILTER_CHARS: usize = 500;

pub struct CodeSearchQuery {
    pub query: String,
    regex: bool,
    match_case: bool,
    whole_words: bool,
    repo: Option<String>,
    path: Option<String>,
    language: Option<Vec<String>>,
    /// The most file matches to return. The tool's schema does not declare it,
    /// but models pass it because `web_search` has it. The vendor has no such
    /// option, so the limit is applied to the vendor's reply.
    max_results: Option<u8>,
}

impl CodeSearchQuery {
    pub fn parse(args: &Map<String, Value>) -> Result<Self, CodeSearchRefusal> {
        let invalid = |field: &str| CodeSearchRefusal::invalid(field);
        for field in args.keys() {
            if !matches!(
                field.as_str(),
                "query"
                    | "regex"
                    | "match_case"
                    | "whole_words"
                    | "repo"
                    | "path"
                    | "language"
                    | "max_results"
            ) {
                return Err(invalid(field));
            }
        }
        let query = args
            .get("query")
            .and_then(Value::as_str)
            .map(str::trim)
            .ok_or_else(|| invalid("query"))?;
        if query.trim().is_empty() || query.chars().count() > 500 {
            return Err(invalid("query"));
        }
        let boolean = |field: &str| match args.get(field) {
            None | Some(Value::Null) => Ok(false),
            Some(value) => value.as_bool().ok_or_else(|| invalid(field)),
        };
        let string = |field: &str| match args.get(field) {
            None | Some(Value::Null) => Ok(None),
            Some(value) => value
                .as_str()
                .filter(|s| s.chars().count() <= MAX_FILTER_CHARS)
                .map(|s| Some(s.to_string()))
                .ok_or_else(|| invalid(field)),
        };
        let language = match args.get("language") {
            None | Some(Value::Null) => None,
            Some(value) => {
                let values = value
                    .as_array()
                    .filter(|v| v.len() <= 10)
                    .ok_or_else(|| invalid("language"))?;
                Some(
                    values
                        .iter()
                        .map(|v| {
                            v.as_str()
                                .filter(|s| s.chars().count() <= MAX_FILTER_CHARS)
                                .map(str::to_string)
                                .ok_or_else(|| invalid("language"))
                        })
                        .collect::<Result<Vec<_>, _>>()?,
                )
            }
        };
        let max_results = match args.get("max_results") {
            None | Some(Value::Null) => None,
            Some(value) => {
                Some(clamped_count(value, MAX_MATCHES).ok_or_else(|| invalid("max_results"))?)
            }
        };
        Ok(Self {
            query: query.to_string(),
            regex: boolean("regex")?,
            match_case: boolean("match_case")?,
            whole_words: boolean("whole_words")?,
            repo: string("repo")?,
            path: string("path")?,
            language,
            max_results,
        })
    }

    /// The most file matches the reply may show.
    pub(crate) fn match_limit(&self) -> u8 {
        self.max_results.unwrap_or(MAX_MATCHES)
    }

    /// The filters the caller set, for the search's audit row: each search
    /// option that is on and each repository, path or language filter given.
    /// They name what a search reads and are public, so they are recorded as
    /// they are.
    pub(crate) fn audited_filters(&self) -> serde_json::Map<String, Value> {
        let mut filters = serde_json::Map::new();
        for (name, on) in [
            ("regex", self.regex),
            ("match_case", self.match_case),
            ("whole_words", self.whole_words),
        ] {
            if on {
                filters.insert(name.into(), true.into());
            }
        }
        if let Some(repo) = &self.repo {
            filters.insert("repo".into(), repo.clone().into());
        }
        if let Some(path) = &self.path {
            filters.insert("path".into(), path.clone().into());
        }
        if let Some(language) = &self.language {
            filters.insert("language".into(), language.clone().into());
        }
        if let Some(max_results) = self.max_results {
            filters.insert("max_results".into(), max_results.into());
        }
        filters
    }

    pub fn vendor_args(&self) -> Value {
        let mut args = json!({
            "query": self.query,
            "useRegexp": self.regex,
            "matchCase": self.match_case,
            "matchWholeWords": self.whole_words,
        });
        if let Some(repo) = &self.repo {
            args["repo"] = json!(repo);
        }
        if let Some(path) = &self.path {
            args["path"] = json!(path);
        }
        if let Some(language) = &self.language {
            args["language"] = json!(language);
        }
        args
    }
}

/// The requests a search can become: with every filter at its longest, and
/// with none.
pub(crate) fn example_vendor_args() -> Vec<Value> {
    let text = "q".repeat(MAX_FILTER_CHARS);
    let bare = CodeSearchQuery {
        query: text.clone(),
        regex: true,
        match_case: false,
        whole_words: false,
        repo: None,
        path: None,
        language: None,
        max_results: None,
    };
    let without_filters = bare.vendor_args();
    let filtered = CodeSearchQuery {
        repo: Some(text.clone()),
        path: Some(text.clone()),
        language: Some(vec![text; 10]),
        ..bare
    };
    vec![without_filters, filtered.vendor_args()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn optional_filters_are_bounded_and_null_is_absent() {
        let args = json!({"query":format!(" {} ", "x".repeat(500)), "repo":null, "path":null, "language":null, "regex":null});
        let query = CodeSearchQuery::parse(args.as_object().unwrap())
            .expect("trimmed query and absent null filters are valid");
        assert_eq!(query.vendor_args()["query"], "x".repeat(500));
        for args in [
            json!({"query":"x", "repo":"x".repeat(501)}),
            json!({"query":"x", "path":"x".repeat(501)}),
            json!({"query":"x", "language":["x".repeat(501)]}),
        ] {
            assert!(
                CodeSearchQuery::parse(args.as_object().unwrap()).is_err(),
                "filters must have a length cap"
            );
        }
    }

    #[test]
    fn argument_mapping_is_exact_and_closed() {
        let args = json!({"query":"foo.*bar", "regex":true, "match_case":true, "whole_words":true,
            "repo":"owner/repo", "path":"src/", "language":["Rust", "Go"]});
        let parsed = CodeSearchQuery::parse(args.as_object().unwrap()).unwrap();
        assert_eq!(
            parsed.vendor_args(),
            json!({"query":"foo.*bar", "useRegexp":true,
            "matchCase":true, "matchWholeWords":true, "repo":"owner/repo", "path":"src/", "language":["Rust", "Go"]})
        );
        assert_eq!(
            CodeSearchQuery::parse(json!({"query":"foo"}).as_object().unwrap())
                .unwrap()
                .vendor_args(),
            json!({"query":"foo", "useRegexp":false, "matchCase":false, "matchWholeWords":false})
        );
    }

    #[test]
    fn an_undeclared_result_count_is_clamped_and_never_sent() {
        for (asked, limit) in [
            (json!(null), 20),
            (json!(-1), 1),
            (json!(0), 1),
            (json!(5), 5),
            (json!(100), 20),
        ] {
            let args = json!({"query":"x", "max_results":asked});
            let query = CodeSearchQuery::parse(args.as_object().unwrap()).unwrap();
            assert_eq!(query.match_limit(), limit, "{asked}");
            assert!(query.vendor_args().get("max_results").is_none());
        }
    }

    #[test]
    fn invalid_arguments_are_refused() {
        for (args, field) in [
            (json!({"query":"foo", "useRegexp":true}), "useRegexp"),
            (
                json!({"query":"foo", "agent_assertion":{}}),
                "agent_assertion",
            ),
            (json!({"query":" "}), "query"),
            (json!({"query":"x".repeat(501)}), "query"),
            (json!({"query":1}), "query"),
            (json!({}), "query"),
            (json!({"query":"x", "regex":"true"}), "regex"),
            (json!({"query":"x", "language":[1]}), "language"),
            (json!({"query":"x", "max_results":2.5}), "max_results"),
            (json!({"query":"x", "max_results":"5"}), "max_results"),
            (json!({"query":"x", "maxResults":5}), "maxResults"),
            (json!({"query":"x", "language":vec!["Rust";11]}), "language"),
        ] {
            let error = CodeSearchQuery::parse(args.as_object().unwrap())
                .err()
                .unwrap()
                .to_wire();
            assert_eq!(error["error"]["code"], "invalid_query");
            assert_eq!(error["error"]["field"], field);
        }
        assert!(
            CodeSearchQuery::parse(json!({"query":"é".repeat(500)}).as_object().unwrap()).is_ok()
        );
    }
}
