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

    fn lines(&self) -> String {
        let more = self.total.saturating_sub(self.shown.len() as u64);
        if more == 0 {
            self.shown.join("\n")
        } else {
            format!("{}\nand {more} more", self.shown.join("\n"))
        }
    }

    fn commas(&self) -> String {
        let shown = self.shown.join(", ");
        let more = self.total.saturating_sub(self.shown.len() as u64);
        if more == 0 {
            shown
        } else {
            format!("{shown} and {more} more")
        }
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

    fn semicolons(&self) -> String {
        self.shown
            .iter()
            .map(|item| item.label.as_str())
            .collect::<Vec<_>>()
            .join("; ")
    }
}

#[derive(Clone, Copy, Debug)]
pub enum PermissionHow {
    Tick,
    Allow,
}

impl PermissionHow {
    const OPTIONS: &[&str] = &["tick", "allow"];

    fn value(self) -> Value {
        Value::choice(match self {
            Self::Tick => "tick",
            Self::Allow => "allow",
        })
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
}

fn here(only_here: bool) -> &'static str {
    if only_here {
        " on this computer"
    } else {
        ""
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
    ($key:literal, profile) => {
        StaticValueSpec::new($key, ValueType::Name).optional()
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
        $out.with_value($key, $field.value())
    };
    ($out:ident, $key:literal, $field:ident, sign_in) => {
        $out.with_value($key, Value::choice($field.code()))
    };
    ($out:ident, $key:literal, $field:ident, profile) => {
        if let Some(name) = $field {
            $out.with_value($key, Value::name(name))
        } else {
            $out
        }
    };
    ($out:ident, $key:literal, $field:ident, permissions) => {
        $out.with_value($key, $field.value()?)
    };
}

// Every variant declares the English, the wire values and their published types together.
macro_rules! phrases {
    ($( $variant:ident $( { $( $field:ident : $ty:ty => $key:literal : $kind:ident = $sample:expr ),+ $(,)? } )?
        => $code:literal, $position:literal, $about:literal, $template:literal; $english:expr; )+) => {
        #[derive(Clone, Debug)]
        pub enum Phrase { $( $variant $( { $( $field: $ty ),+ } )?, )+ }

        pub(crate) const DEFINITIONS: &[StaticPhraseDefinition] = &[
            $( StaticPhraseDefinition::new($code, $position, $about)
                .with_values(&[ $( $( spec!($key, $kind) ),+ )? ]), )+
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
        pub const TEMPLATES: &[(&str, &str, &str)] = &[ $( ($code, $position, $template), )+ ];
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
pub use phrases::Phrase;
pub(crate) use phrases::DEFINITIONS;
#[cfg(any(test, feature = "test-support"))]
pub use phrases::TEMPLATES;
