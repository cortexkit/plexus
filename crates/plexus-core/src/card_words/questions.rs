//! Whole reasons for the system's Verify it's you window.

use super::*;

pub const MAX_SUMMARY_CHARS: usize = 200;

#[derive(Clone, Debug)]
pub struct Question {
    pub summary: String,
    pub words: Option<WirePhrase>,
}

impl Question {
    pub fn plain(summary: impl Into<String>) -> Self {
        Self {
            summary: summary.into(),
            words: None,
        }
    }
}

// Reuse the card declaration for wording and wire facts. Visit only the values
// when fitting a sentence, never the literal words around them.
macro_rules! questions {
    ($( $variant:ident $( { $( $field:ident : $ty:ty => $key:literal : $kind:ident = $sample:expr ),+ } )?
        => $code:literal, $about:literal; $english:expr; )+) => {
        phrases! { $( $variant $( { $( $field: $ty => $key: $kind = $sample ),+ } )?
            => $code, "system_reason", $about; $english; )+ }

        impl Phrase {
            fn visit<'a>(&'a mut self, values: &mut Vec<&'a mut String>) -> bool {
                match self { $( Self::$variant $( { $( $field ),+ } )? => {
                    false $( $( | collect($field, values) )+ )?
                }, )+ }
            }
        }

        #[cfg(any(test, feature = "test-support"))]
        pub fn english_from_words(wire: &WirePhrase) -> Option<String> {
            let phrase = match wire.code.as_str() {
                $( $code => Phrase::$variant $( { $( $field: read_value(wire.values.get($key)?)? ),+ } )?, )+
                _ => return None,
            };
            Some(phrase.english())
        }
    };
}

impl From<Phrase> for Question {
    fn from(mut phrase: Phrase) -> Self {
        let mut values = Vec::new();
        let mut cut = phrase.visit(&mut values);
        for value in values {
            let clean: String = value
                .chars()
                .map(|ch| {
                    if subc_protocol::manifest::is_display_safe_char(ch)
                        && !crate::text::is_hidden(ch)
                    {
                        ch
                    } else {
                        ' '
                    }
                })
                .collect();
            *value = match clean.trim() {
                "" => "unnamed".into(),
                clean => clean.into(),
            };
        }
        let mut summary = phrase.english();
        loop {
            let excess = summary.chars().count().saturating_sub(MAX_SUMMARY_CHARS);
            if excess == 0 {
                break;
            }
            let mut values = Vec::new();
            phrase.visit(&mut values);
            let value = values
                .into_iter()
                .max_by_key(|value| value.chars().count())
                .expect("only a value can make a reason too long");
            let len = value.chars().count();
            assert!(len > 1, "the fixed text of a question must fit");
            *value = crate::text::bounded_label(value, len.saturating_sub(excess).max(1))
                .expect("a cleaned name is nonblank");
            cut = true;
            summary = phrase.english();
        }
        let words = if cut {
            None
        } else if let Some(Text::Phrase(wire)) = phrase.text() {
            Some(wire)
        } else {
            None
        };
        Self { summary, words }
    }
}

trait QuestionValue {
    fn collect<'a>(&'a mut self, values: &mut Vec<&'a mut String>) -> bool;

    #[cfg(any(test, feature = "test-support"))]
    fn read(value: &Value) -> Option<Self>
    where
        Self: Sized;
}

fn collect<'a>(value: &'a mut impl QuestionValue, values: &mut Vec<&'a mut String>) -> bool {
    value.collect(values)
}

#[cfg(any(test, feature = "test-support"))]
fn read_value<T: QuestionValue>(value: &Value) -> Option<T> {
    T::read(value)
}

impl QuestionValue for String {
    fn collect<'a>(&'a mut self, values: &mut Vec<&'a mut String>) -> bool {
        values.push(self);
        false
    }

    #[cfg(any(test, feature = "test-support"))]
    fn read(value: &Value) -> Option<Self> {
        match value {
            Value::String(name) => Some(name.clone()),
            _ => None,
        }
    }
}

impl QuestionValue for Thing {
    fn collect<'a>(&'a mut self, values: &mut Vec<&'a mut String>) -> bool {
        self.name.collect(values)
    }

    #[cfg(any(test, feature = "test-support"))]
    fn read(value: &Value) -> Option<Self> {
        match value {
            Value::Thing {
                id,
                name: Some(name),
            } => Some(Self::new(id, name)),
            _ => None,
        }
    }
}

impl QuestionValue for Names {
    fn collect<'a>(&'a mut self, values: &mut Vec<&'a mut String>) -> bool {
        self.shown.truncate(MAX_LISTED);
        let cut = self.total > self.shown.len() as u64;
        values.extend(&mut self.shown);
        cut
    }

    #[cfg(any(test, feature = "test-support"))]
    fn read(value: &Value) -> Option<Self> {
        match value {
            Value::Names { names, total } => Some(Self {
                shown: names.clone(),
                total: *total,
            }),
            _ => None,
        }
    }
}

impl QuestionValue for u64 {
    fn collect<'a>(&'a mut self, _: &mut Vec<&'a mut String>) -> bool {
        false
    }

    #[cfg(any(test, feature = "test-support"))]
    fn read(value: &Value) -> Option<Self> {
        match value {
            Value::Integer(count) => Some(*count),
            _ => None,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
use translation::*;

#[cfg(any(test, feature = "test-support"))]
mod translation {
    use super::*;

    pub(super) fn juniper() -> Thing {
        Thing::new("agent_juniper", "Juniper")
    }
    pub(super) fn linear() -> Thing {
        Thing::new("@cortexkit/plugin-linear", "Linear")
    }
    pub(super) fn gmail() -> Thing {
        Thing::new("@cortexkit/plugin-gmail", "Gmail")
    }
    pub(super) fn create_issue() -> String {
        "Create issue".into()
    }
    pub(super) fn search_tool() -> String {
        "Search".into()
    }
    pub(super) fn cedar_address() -> String {
        "cedar@example.com".into()
    }
    pub(super) fn notes() -> String {
        "Notes".into()
    }
    pub(super) fn address() -> String {
        "https://notes.example.com/mcp".into()
    }
    pub(super) fn clock() -> String {
        "Clock".into()
    }
    pub(super) fn command() -> String {
        "clock-mcp --utc".into()
    }
    pub(super) fn fonsos() -> Names {
        Names::all(vec!["Juniper".into(), "Willow".into()])
    }
    pub(super) fn tools() -> Names {
        Names::all(vec!["time".into(), "zone".into()])
    }

    pub(super) fn translation_forms(phrase: Phrase) -> Vec<(String, Phrase)> {
        match phrase {
            Phrase::AcceptProgramAndTools {
                plugin, command, ..
            } => [1, 3]
                .into_iter()
                .map(|count| {
                    (
                        if count == 1 {
                            "`count` = 1"
                        } else {
                            "`count` > 1"
                        }
                        .into(),
                        Phrase::AcceptProgramAndTools {
                            plugin: plugin.clone(),
                            command: command.clone(),
                            count,
                        },
                    )
                })
                .collect(),
            Phrase::ApproveTools { plugin, .. } => [Names::all(vec!["time".into()]), tools()]
                .into_iter()
                .map(|tools| {
                    (
                        if tools.total == 1 {
                            "`tools.total` = 1"
                        } else {
                            "`tools.total` > 1"
                        }
                        .into(),
                        Phrase::ApproveTools {
                            plugin: plugin.clone(),
                            tools,
                        },
                    )
                })
                .collect(),
            _ => vec![(String::new(), phrase)],
        }
    }

    pub(super) fn translation_english(phrase: Phrase) -> String {
        let question: Question = phrase.into();
        let mut english = question.summary;
        for (key, value) in question.words.expect("valid question example").values {
            let shown = match value {
                Value::Thing { name, .. } => name.expect("example thing name"),
                Value::String(name) => name,
                Value::Names { names, total } => listed(&names, total),
                Value::Integer(count) => count.to_string(),
                _ => panic!("unsupported question value {key}"),
            };
            assert!(
                english.contains(&shown),
                "question lost {key} ({shown}) in {english}"
            );
            english = english.replace(&shown, &format!("{{{key}}}"));
        }
        english
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn question_samples_are_published_and_render_from_wire_facts() {
        let list = crate::causes::list();
        let rows = translation_rows();
        for phrase in samples() {
            let question: Question = phrase.into();
            let words = question.words.unwrap();
            list.allows_phrase(&words).unwrap();
            assert_eq!(english_from_words(&words).unwrap(), question.summary);
            assert!(!question.summary.contains('\''), "{}", question.summary);
            assert!(rows
                .iter()
                .any(|(code, position, _, _)| *code == words.code && *position == "system_reason"));
        }
    }
}

// The service compares this English with the translators' list letter for letter, and
// that list writes the typographic apostrophe.
questions! {
    LetUsePlugin { fonso: Thing => "fonso": fonso = juniper(), plugin: Thing => "plugin": plugin = linear() }
        => "ask_let_use_plugin", "Give one Fonso access to an installed plugin.";
        format!("let {fonso} use {plugin}");
    StopPlugin { fonso: Thing => "fonso": fonso = juniper(), plugin: Thing => "plugin": plugin = linear() }
        => "ask_stop_plugin", "Take away one Fonso's access to an installed plugin.";
        format!("stop {fonso} using {plugin}");
    LetUseTool { fonso: Thing => "fonso": fonso = juniper(), tool: String => "tool": Name = create_issue(), plugin: Thing => "plugin": plugin = linear() }
        => "ask_let_use_tool", "Always allow one Fonso to use a named tool.";
        format!("let {fonso} use the tool {tool} in {plugin} without asking");
    LetEmail { fonso: Thing => "fonso": fonso = juniper(), address: String => "address": Name = cedar_address(), plugin: Thing => "plugin": plugin = gmail() }
        => "ask_let_email", "Always allow one Fonso to send mail to an address using a named plugin.";
        format!("let {fonso} email {address} with {plugin} without asking");
    LetAllUseTool { plugin: Thing => "plugin": plugin = linear(), tool: String => "tool": Name = create_issue() }
        => "ask_let_all_use_tool", "Always allow a named tool for every Fonso that uses the plugin.";
        format!("let every Fonso that uses {plugin} run {tool} without asking");
    LetAllRead { plugin: Thing => "plugin": plugin = linear() }
        => "ask_let_all_read", "Let every Fonso using the plugin read unasked; tools that change data still ask by default.";
        format!("let every Fonso that uses {plugin} read with it without asking. Changes still ask you first");
    UnblockTool { tool: String => "tool": Name = create_issue(), plugin: Thing => "plugin": plugin = linear() }
        => "ask_unblock_tool", "Change a named tool's policy from block to ask first.";
        format!("stop blocking {tool} in {plugin}. It asks you first then, unless you always allowed it");
    AddServer { plugin: String => "plugin": Name = notes(), place: String => "place": Name = address() }
        => "ask_add_server", "Add an MCP server without giving a Fonso access yet.";
        format!("add the MCP server “{plugin}” ({place}). No Fonso may use it yet");
    AddServerFor { plugin: String => "plugin": Name = notes(), place: String => "place": Name = address(), fonsos: Names => "fonsos": Names = fonsos() }
        => "ask_add_server_for", "Add an MCP server and give the listed Fonsos access.";
        format!("add the MCP server “{plugin}” ({place}) for {}", fonsos.listed());
    LetUseProgram { fonsos: Names => "fonsos": Names = fonsos(), plugin: String => "plugin": Name = clock(), command: String => "command": Name = command() }
        => "ask_let_use_program", "Give the listed Fonsos access to the named local program.";
        format!("let {} use the local program “{plugin}” ({command})", fonsos.listed());
    AcceptProgram { plugin: String => "plugin": Name = clock(), command: String => "command": Name = command() }
        => "ask_accept_program", "Accept the reviewed version of a changed local program no Fonso uses.";
        format!("accept the changed local program “{plugin}” ({command})");
    AcceptProgramFor { plugin: String => "plugin": Name = clock(), command: String => "command": Name = command(), fonsos: Names => "fonsos": Names = fonsos() }
        => "ask_accept_program_for", "Accept the reviewed version of a changed local program for its current Fonsos.";
        format!("accept the changed local program “{plugin}” ({command}) for {}", fonsos.listed());
    AcceptProgramAndTools { plugin: String => "plugin": Name = clock(), command: String => "command": Name = command(), count: u64 => "count": Count = 3 }
        => "ask_accept_program_and_tools", "Accept a changed program as part of approving its held tools.";
        format!("accept the changed local program “{plugin}” ({command}) and approve {count} {}", if *count == 1 { "tool" } else { "tools" });
    ApproveTools { tools: Names => "tools": Names = tools(), plugin: String => "plugin": Name = clock() }
        => "ask_approve_tools", "Approve the named tools that were held for review.";
        format!("approve the {} {} in “{plugin}”", if tools.total == 1 { "tool" } else { "tools" }, tools.listed());
    TurnOnTool { tool: String => "tool": Name = create_issue(), plugin: Thing => "plugin": plugin = linear() }
        => "ask_turn_on_tool", "Enable a tool that was turned off.";
        format!("turn the tool {tool} in {plugin} on again");
    MarkRead { tool: String => "tool": Name = search_tool(), plugin: Thing => "plugin": plugin = linear() }
        => "ask_mark_read", "Classify an enabled tool as read-only, which does not ask by default.";
        format!("mark the tool {tool} in {plugin} as one that only reads. It doesn’t ask first then");
    TurnOnAndMarkRead { tool: String => "tool": Name = search_tool(), plugin: Thing => "plugin": plugin = linear() }
        => "ask_turn_on_and_mark_read", "Enable a tool and classify it as read-only in the same change.";
        format!("turn the tool {tool} in {plugin} on again and mark it as one that only reads");
    RemoveServer { plugin: String => "plugin": Name = notes() }
        => "ask_remove_server", "Remove an added MCP server and the permissions attached to it.";
        format!("remove the MCP server “{plugin}” and everything that was permitted for it");
    TakeBackTool { fonso: Thing => "fonso": fonso = juniper(), tool: String => "tool": Name = create_issue(), plugin: Thing => "plugin": plugin = linear() }
        => "ask_take_back_tool", "Remove a standing allow for one Fonso and one tool.";
        format!("take back that {fonso} may use the tool {tool} in {plugin} without asking");
    TakeBackEmail { fonso: Thing => "fonso": fonso = juniper(), address: String => "address": Name = cedar_address() }
        => "ask_take_back_email", "Remove a standing allow for one Fonso to send email to one address.";
        format!("take back that {fonso} may email {address} without asking");
    LiftDeny { fonso: Thing => "fonso": fonso = juniper(), tool: String => "tool": Name = create_issue(), plugin: Thing => "plugin": plugin = linear() }
        => "ask_lift_deny", "Lift the denial that prevents one Fonso from using a tool, without promising approval-free use.";
        format!("let {fonso} use the tool {tool} in {plugin} again. You had forbidden it");
    LiftDenyEmail { fonso: Thing => "fonso": fonso = juniper(), address: String => "address": Name = cedar_address() }
        => "ask_lift_deny_email", "Lift the denial that prevents a Fonso from emailing an address.";
        format!("let {fonso} email {address} again. You had forbidden it");
    RemoveUnreadable => "ask_remove_unreadable", "Remove a permission whose effect could not be read.";
        "remove a permission that Service Connections couldn’t read".into();
}
