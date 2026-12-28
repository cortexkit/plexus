//! The English and the facts of each text on a card come from the same phrase.

use cortexkit_causes::{
    Join, Phrase as WirePhrase, StaticPhraseDefinition, StaticValueSpec, Text, Value, ValueType,
};
use std::fmt;

#[derive(Clone, Debug)]
pub struct Thing {
    pub id: String,
    pub name: String,
}

impl Thing {
    pub fn new(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
        }
    }

    fn value(&self) -> Value {
        Value::thing_named(&self.id, &self.name)
    }
}

impl fmt::Display for Thing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name)
    }
}

/// The most names or permissions that one phrase takes. With more, the whole card would
/// stay English.
pub const MAX_LISTED: usize = cortexkit_causes::MAX_NAMES;

#[derive(Clone, Debug)]
pub struct Names {
    pub shown: Vec<String>,
    pub total: u64,
}

impl Names {
    pub fn all(shown: Vec<String>) -> Self {
        Self {
            total: shown.len() as u64,
            shown,
        }
    }

    fn value(&self) -> Value {
        Value::names(&self.shown, self.total)
    }

    fn listed(&self) -> String {
        listed(&self.shown, self.total)
    }
}

fn listed(shown: &[String], total: u64) -> String {
    let more = total.saturating_sub(shown.len() as u64);
    match (shown.split_last(), more) {
        (None, _) => String::new(),
        (Some(_), 1..) => format!("{} and {more} more", shown.join(", ")),
        (Some((last, [])), 0) => last.clone(),
        (Some((last, rest)), 0) => format!("{} and {last}", rest.join(", ")),
    }
}

#[derive(Clone, Debug)]
pub struct Permissions {
    pub shown: Vec<crate::scope_labels::PermissionWord>,
    pub total: u64,
}

impl Permissions {
    fn value(&self) -> Option<Value> {
        let choices = self
            .shown
            .iter()
            .map(|permission| permission.code)
            .collect::<Option<Vec<_>>>()?;
        Some(Value::choices(choices, self.total))
    }

    fn quoted(&self) -> String {
        listed(
            &self
                .shown
                .iter()
                .map(|item| format!("“{}”", item.label))
                .collect::<Vec<_>>(),
            self.total,
        )
    }
}

#[derive(Clone, Copy, Debug)]
pub enum PermissionHow {
    Tick,
    Allow,
}

impl PermissionHow {
    const OPTIONS: &[&str] = &["tick", "allow"];

    fn code(self) -> &'static str {
        match self {
            Self::Tick => "tick",
            Self::Allow => "allow",
        }
    }

    fn english(self) -> &'static str {
        match self {
            Self::Tick => "ticked",
            Self::Allow => "allowed",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum SignInHow {
    Oauth,
    ApiKey,
    None,
}

impl SignInHow {
    const OPTIONS: &[&str] = &["oauth", "api_key", "none"];

    fn code(self) -> &'static str {
        match self {
            Self::Oauth => "oauth",
            Self::ApiKey => "api_key",
            Self::None => "none",
        }
    }

    fn english(self) -> &'static str {
        match self {
            Self::Oauth => "You sign in on the service's own page",
            Self::ApiKey => "Needs an API key of yours",
            Self::None => "Needs no sign-in",
        }
    }
}

/// As the apps round the size that goes with the phrase.
fn kilobytes(bytes: u64) -> u64 {
    (bytes + 500) / 1_000
}

fn here(only_here: bool) -> &'static str {
    if only_here {
        " on this computer"
    } else {
        ""
    }
}

/// A tool rule's destination always has an address or host.
#[derive(Clone, Debug)]
pub enum RowDestination {
    Exact(String),
    Subdomains(String),
    EveryoneAt(String),
}

impl RowDestination {
    fn facts(&self) -> (&'static str, &str) {
        match self {
            Self::Exact(address) => ("exact", address),
            Self::Subdomains(host) => ("subdomains", host),
            Self::EveryoneAt(domain) => ("everyone_at", domain),
        }
    }

    /// The destination of one call, after "when the destination is".
    fn one_of(&self) -> String {
        match self {
            Self::Subdomains(host) => format!("{host} or one of its subdomains"),
            _ => self.to_string(),
        }
    }
}

impl fmt::Display for RowDestination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exact(address) => f.write_str(address),
            Self::Subdomains(host) => write!(f, "{host} and its subdomains"),
            Self::EveryoneAt(domain) => write!(f, "anyone at {domain}"),
        }
    }
}

impl crate::email::Recipients {
    fn row_facts(&self) -> (&'static str, Option<&str>) {
        match self {
            Self::Exact(address) => ("exact", Some(address)),
            Self::Domain(domain) => ("everyone_at", Some(domain)),
            Self::Anyone => ("anyone", None),
        }
    }
}

macro_rules! spec {
    ($key:literal, plugin) => {
        StaticValueSpec::thing($key, "plugin")
    };
    ($key:literal, fonso) => {
        StaticValueSpec::thing($key, "fonso")
    };
    ($key:literal, where_) => {
        StaticValueSpec::choice($key, &["this_computer"]).optional()
    };
    ($key:literal, how) => {
        StaticValueSpec::choice($key, PermissionHow::OPTIONS)
    };
    ($key:literal, sign_in) => {
        StaticValueSpec::choice($key, SignInHow::OPTIONS)
    };
    ($key:literal, permissions) => {
        StaticValueSpec {
            options: Some(crate::scope_labels::PERMISSION_CODES),
            ..StaticValueSpec::new($key, ValueType::Choices)
        }
    };
    ($key:literal, $kind:ident) => {
        StaticValueSpec::new($key, ValueType::$kind)
    };
}

// Some facts share one Rust value so a phrase can't name a kind of destination
// without supplying its address, or supply an address for every recipient.
macro_rules! specs {
    (@acc [$($out:expr,)*]) => { &[$($out,)*] };
    (@acc [$($out:expr,)*] $key:literal: destination, $($rest:tt)*) => {
        specs!(@acc [$($out,)*
            StaticValueSpec::choice($key, &["exact", "subdomains", "everyone_at"]),
            StaticValueSpec::new("address", ValueType::Name),
        ] $($rest)*)
    };
    (@acc [$($out:expr,)*] $key:literal: optional_destination, $($rest:tt)*) => {
        specs!(@acc [$($out,)*
            StaticValueSpec::choice($key, &["exact", "subdomains", "everyone_at"]).optional(),
            StaticValueSpec::new("address", ValueType::Name).optional(),
        ] $($rest)*)
    };
    (@acc [$($out:expr,)*] $key:literal: recipient, $($rest:tt)*) => {
        specs!(@acc [$($out,)*
            StaticValueSpec::choice($key, &["exact", "everyone_at", "anyone"]),
            StaticValueSpec::new("address", ValueType::Name).optional(),
        ] $($rest)*)
    };
    (@acc [$($out:expr,)*] $key:literal: $kind:ident, $($rest:tt)*) => {
        specs!(@acc [$($out,)* spec!($key, $kind),] $($rest)*)
    };
}

macro_rules! add {
    ($out:ident, $key:literal, $field:ident, plugin) => {
        $out.with_value($key, $field.value())
    };
    ($out:ident, $key:literal, $field:ident, fonso) => {
        $out.with_value($key, $field.value())
    };
    ($out:ident, $key:literal, $field:ident, Name) => {
        $out.with_value($key, Value::name($field))
    };
    ($out:ident, $key:literal, $field:ident, Names) => {
        $out.with_value($key, $field.value())
    };
    ($out:ident, $key:literal, $field:ident, Count) => {
        $out.with_value($key, Value::count(*$field))
    };
    ($out:ident, $key:literal, $field:ident, Size) => {
        $out.with_value($key, Value::size(*$field))
    };
    ($out:ident, $key:literal, $field:ident, where_) => {
        if *$field {
            $out.with_value($key, Value::choice("this_computer"))
        } else {
            $out
        }
    };
    ($out:ident, $key:literal, $field:ident, how) => {
        $out.with_value($key, Value::choice($field.code()))
    };
    ($out:ident, $key:literal, $field:ident, sign_in) => {
        $out.with_value($key, Value::choice($field.code()))
    };
    ($out:ident, $key:literal, $field:ident, permissions) => {
        $out.with_value($key, $field.value()?)
    };
    ($out:ident, $key:literal, $field:ident, destination) => {{
        let (place, address) = $field.facts();
        $out.with_value($key, Value::choice(place))
            .with_value("address", Value::name(address))
    }};
    ($out:ident, $key:literal, $field:ident, optional_destination) => {
        match $field {
            Some(destination) => add!($out, $key, destination, destination),
            None => $out,
        }
    };
    ($out:ident, $key:literal, $field:ident, recipient) => {{
        let (place, address) = $field.row_facts();
        let phrase = $out.with_value($key, Value::choice(place));
        match address {
            Some(address) => phrase.with_value("address", Value::name(address)),
            None => phrase,
        }
    }};
}

// Every variant declares the English, the wire values and their published types together.
macro_rules! phrases {
    ($( $variant:ident $( { $( $field:ident : $ty:ty => $key:literal : $kind:ident = $sample:expr ),+ $(,)? } )?
        => $code:literal, $position:literal, $about:literal; $english:expr; )+) => {
        #[derive(Clone, Debug)]
        pub enum Phrase { $( $variant $( { $( $field: $ty ),+ } )?, )+ }

        pub(crate) const DEFINITIONS: &[StaticPhraseDefinition] = &[
            $( StaticPhraseDefinition::new($code, $position, $about)
                .with_values(specs!(@acc [] $( $( $key: $kind, )+ )?)), )+
        ];

        impl Phrase {
            pub fn english(&self) -> String {
                match self { $( Self::$variant $( { $( $field ),+ } )? => $english, )+ }
            }

            pub fn text(&self) -> Option<Text> {
                let phrase = match self {
                    $( Self::$variant $( { $( $field ),+ } )? => {
                        let phrase = WirePhrase::new($code).with_module("plexus");
                        $( $( let phrase = add!(phrase, $key, $field, $kind); )+ )?
                        phrase
                    } )+
                };
                let text = Text::Phrase(phrase);
                text.check().ok()?;
                Some(text)
            }
        }

        #[cfg(test)]
        fn samples() -> Vec<Phrase> {
            vec![ $( Phrase::$variant $( { $( $field: $sample ),+ } )?, )+ ]
        }

        #[cfg(any(test, feature = "test-support"))]
        pub fn translation_rows() -> Vec<(&'static str, &'static str, String, String)> {
            let mut rows = Vec::new();
            $( if !$code.starts_with("row_") {
                let sample = Phrase::$variant $( { $( $field: $sample ),+ } )?;
                for (form, phrase) in translation_forms(sample) {
                    rows.push(($code, $position, form, translation_english(phrase)));
                }
            } )+
            rows
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Say {
    pub english: String,
    pub words: Option<Text>,
}

impl From<Phrase> for Say {
    fn from(phrase: Phrase) -> Self {
        Self {
            english: phrase.english(),
            words: phrase.text(),
        }
    }
}

impl Say {
    pub fn as_written(english: impl Into<String>) -> Self {
        Self {
            english: english.into(),
            words: Some(Text::AsWritten),
        }
    }

    pub fn english_only(english: impl Into<String>) -> Self {
        Self {
            english: english.into(),
            words: None,
        }
    }

    pub fn sentences(parts: impl IntoIterator<Item = Self>) -> Self {
        Self::list("sentences", parts)
    }

    pub fn list(join: &str, parts: impl IntoIterator<Item = Self>) -> Self {
        let separator = match join {
            "sentences" => " ",
            "paragraphs" => "\n\n",
            "dots" => " · ",
            "commas" => ", ",
            "semicolons" => "; ",
            "lines" => "\n",
            _ => unreachable!("unknown card text join"),
        };
        let parts: Vec<_> = parts.into_iter().collect();
        let english = parts
            .iter()
            .map(|part| part.english.as_str())
            .collect::<Vec<_>>()
            .join(separator);
        let words = parts
            .into_iter()
            .map(|part| match part.words? {
                Text::AsWritten => Some(Text::written(part.english)),
                text => Some(text),
            })
            .collect::<Option<Vec<_>>>()
            .and_then(|parts| {
                let text = Text::joined(Join::from(join), parts);
                text.check().ok().map(|()| text)
            });
        Self { english, words }
    }
}

mod phrases;
#[cfg(any(test, feature = "test-support"))]
pub use phrases::translation_rows;
pub use phrases::Phrase;
pub(crate) use phrases::DEFINITIONS;
