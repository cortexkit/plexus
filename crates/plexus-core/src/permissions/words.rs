use super::*;
use crate::card_words::RowDestination;
use crate::email::Recipients;
use crate::manifest::TargetKind;
use crate::targets::TargetScope;
use crate::text::bounded_label_with_cut;

const MAX_ROW_WORDS: usize = 1024;
const MAX_LIST_BYTES: usize = 1024 * 1024;

/// Write the English first. A reader must be able to translate every text on
/// the row, including a problem, or it gets no words for any of them.
pub(crate) fn write_row_words(row: &mut Value, subject: Say, scope: Say, problem: Option<Say>) {
    row["subject_label"] = json!(subject.english);
    row["scope_label"] = json!(scope.english);
    if let Some(problem) = &problem {
        row["problem"] = json!({"reason":"catching_up", "text":problem.english});
    }
    if let (Some(subject), Some(scope)) = (subject.words, scope.words) {
        let mut words = json!({"subject_label":subject, "scope_label":scope});
        if let Some(problem) = problem {
            let Some(text) = problem.words else { return };
            words["problem"] = json!(text);
        }
        if words.to_string().len() <= MAX_ROW_WORDS {
            row["words"] = words;
        }
    }
}

/// Keep every row if the list grows too large. Only the optional words go.
pub fn limit_list_words(rows: &mut [Value]) {
    const ENVELOPE: usize = r#"{"result":{"grants":[]}}"#.len();
    let mut bytes = ENVELOPE + rows.len().saturating_sub(1);
    for row in rows.iter() {
        bytes += row.to_string().len();
        if bytes > MAX_LIST_BYTES {
            for row in rows.iter_mut().filter_map(Value::as_object_mut) {
                row.remove("words");
            }
            break;
        }
    }
}

pub(super) fn without_words_if(say: Say, cut: bool) -> Say {
    if cut {
        Say::english_only(say.english)
    } else {
        say
    }
}

pub(super) fn limited_name(raw: &str, max: usize, fallback: &str) -> (String, bool) {
    bounded_label_with_cut(raw, max).unwrap_or_else(|| (fallback.into(), true))
}

pub(super) fn email_scope(
    agent_id: &str,
    name: Option<&str>,
    from: &str,
    recipients: &Recipients,
    effect: RuleEffect,
) -> Say {
    let (name, cut) = limited_name(name.unwrap_or(agent_id), 200, agent_id);
    let who = Thing::new(agent_id, name);
    let from = from.to_owned();
    let recipients = recipients.clone();
    let phrase = match effect {
        RuleEffect::Allow => Phrase::RowMayEmail {
            who,
            from,
            recipients,
        },
        RuleEffect::Deny => Phrase::RowMayNotEmail {
            who,
            from,
            recipients,
        },
    };
    without_words_if(phrase.into(), cut)
}

#[derive(Clone)]
enum RuleSpeaker {
    Named(Thing),
    Any,
    NoFonso,
}

impl RuleRow {
    pub(super) fn subject(&self) -> Say {
        let plugin = self.heading.clone();
        let phrase = if self.rule.rule.action == "*" {
            Phrase::RowAllTools { plugin }
        } else {
            Phrase::RowTool {
                plugin,
                tool: self.heading_tool.clone(),
            }
        };
        without_words_if(phrase.into(), self.heading_cut)
    }

    pub(super) fn scope(&self, fleet_label: Option<&str>, peer_name: Option<&str>) -> Say {
        let (speaker, holder_cut) = match &self.rule.rule.holder {
            RuleHolder::Agent(id) => named_speaker(id, fleet_label),
            RuleHolder::Paired { caller, .. } => named_speaker(&caller.peer_fingerprint, peer_name),
            RuleHolder::AnyLocal => (RuleSpeaker::Any, false),
            RuleHolder::Module => (RuleSpeaker::NoFonso, false),
        };
        let (target, target_cut) = match &self.rule.rule.target {
            RuleTarget::Action => (None, false),
            RuleTarget::Target { kind, scope, value } => {
                let destination = match (kind, scope) {
                    (_, TargetScope::Exact) => RowDestination::Exact,
                    (TargetKind::WebHost, TargetScope::Domain) => RowDestination::Subdomains,
                    (TargetKind::Email, TargetScope::Domain) => RowDestination::EveryoneAt,
                };
                // Leave room for the words that distinguish a domain from one address.
                let fixed = self
                    .scope_phrase(speaker.clone(), Some(destination(String::new())))
                    .english();
                let room = 200usize.saturating_sub(fixed.chars().count());
                match bounded_label_with_cut(value, room) {
                    Some((address, cut)) => (Some(destination(address)), cut),
                    None => (None, true),
                }
            }
        };
        let mut say = Say::from(self.scope_phrase(speaker, target));
        let cut = holder_cut
            || target_cut
            || if self.reviewed_action.is_some() {
                self.reviewed_cut
            } else {
                self.tool_cut
            };
        if say.english.chars().count() > 200 {
            return Say::english_only(crate::text::shorten_label(&say.english, 200));
        }
        if cut {
            say.words = None;
        }
        say
    }

    fn scope_phrase(&self, speaker: RuleSpeaker, destination: Option<RowDestination>) -> Phrase {
        use Phrase::*;
        use RuleEffect::{Allow, Deny};
        use RuleSpeaker::{Any, Named, NoFonso};

        let effect = self.rule.rule.effect;
        if let Some(what) = &self.reviewed_action {
            return match (effect, speaker) {
                (Allow, Named(who)) => RowMayDo {
                    who,
                    what: what.clone(),
                    destination,
                },
                (Allow, Any) => RowMayDoAny {
                    what: what.clone(),
                    destination,
                },
                (Allow, NoFonso) => RowMayDoNoFonso {
                    what: what.clone(),
                    destination,
                },
                (Deny, Named(who)) => RowMayNotDo {
                    who,
                    what: what.clone(),
                    destination,
                },
                (Deny, Any) => RowMayNotDoAny {
                    what: what.clone(),
                    destination,
                },
                (Deny, NoFonso) => RowMayNotDoNoFonso {
                    what: what.clone(),
                    destination,
                },
            };
        }
        let plugin = self.plugin.clone();
        let tool = self.tool.clone();
        match (effect, speaker, self.rule.rule.action == "*", destination) {
            (Allow, Named(who), false, Some(destination)) => RowMayUseToolFor {
                who,
                tool,
                plugin,
                destination,
            },
            (Allow, Named(who), false, None) => RowMayUseTool { who, tool, plugin },
            (Allow, Named(who), true, Some(destination)) => RowMayUseAllFor {
                who,
                plugin,
                destination,
            },
            (Allow, Named(who), true, None) => RowMayUseAll { who, plugin },
            (Allow, Any, false, Some(destination)) => RowMayUseToolForAny {
                tool,
                plugin,
                destination,
            },
            (Allow, Any, false, None) => RowMayUseToolAny { tool, plugin },
            (Allow, Any, true, Some(destination)) => RowMayUseAllForAny {
                plugin,
                destination,
            },
            (Allow, Any, true, None) => RowMayUseAllAny { plugin },
            (Allow, NoFonso, false, Some(destination)) => RowMayUseToolForNoFonso {
                tool,
                plugin,
                destination,
            },
            (Allow, NoFonso, false, None) => RowMayUseToolNoFonso { tool, plugin },
            (Allow, NoFonso, true, Some(destination)) => RowMayUseAllForNoFonso {
                plugin,
                destination,
            },
            (Allow, NoFonso, true, None) => RowMayUseAllNoFonso { plugin },
            (Deny, Named(who), false, Some(destination)) => RowMayNotUseToolFor {
                who,
                tool,
                plugin,
                destination,
            },
            (Deny, Named(who), false, None) => RowMayNotUseTool { who, tool, plugin },
            (Deny, Named(who), true, Some(destination)) => RowMayNotUseAllFor {
                who,
                plugin,
                destination,
            },
            (Deny, Named(who), true, None) => RowMayNotUseAll { who, plugin },
            (Deny, Any, false, Some(destination)) => RowMayNotUseToolForAny {
                tool,
                plugin,
                destination,
            },
            (Deny, Any, false, None) => RowMayNotUseToolAny { tool, plugin },
            (Deny, Any, true, Some(destination)) => RowMayNotUseAllForAny {
                plugin,
                destination,
            },
            (Deny, Any, true, None) => RowMayNotUseAllAny { plugin },
            (Deny, NoFonso, false, Some(destination)) => RowMayNotUseToolForNoFonso {
                tool,
                plugin,
                destination,
            },
            (Deny, NoFonso, false, None) => RowMayNotUseToolNoFonso { tool, plugin },
            (Deny, NoFonso, true, Some(destination)) => RowMayNotUseAllForNoFonso {
                plugin,
                destination,
            },
            (Deny, NoFonso, true, None) => RowMayNotUseAllNoFonso { plugin },
        }
    }
}

fn named_speaker(id: &str, name: Option<&str>) -> (RuleSpeaker, bool) {
    let (name, cut) = name
        .and_then(|name| bounded_label_with_cut(name, 48))
        .unwrap_or_else(|| limited_name(id, 48, "This caller"));
    (RuleSpeaker::Named(Thing::new(id, name)), cut)
}

pub(crate) fn paired_search_words(capability: SearchCapability, deny: bool) -> (Say, Phrase) {
    let (heading, scope) = match (capability, deny) {
        (SearchCapability::Web, false) => (Phrase::RowWebSearch, Phrase::RowPairedSearchWeb),
        (SearchCapability::Web, true) => (Phrase::RowWebSearch, Phrase::RowPairedNeverSearchWeb),
        (SearchCapability::Code, false) => (Phrase::RowCodeSearch, Phrase::RowPairedSearchCode),
        (SearchCapability::Code, true) => (Phrase::RowCodeSearch, Phrase::RowPairedNeverSearchCode),
    };
    (heading.into(), scope)
}

pub(crate) fn paired_service_words(plugin: Thing, read: bool, deny: bool) -> (Say, Phrase) {
    let heading = Say::as_written(plugin.name.clone());
    let scope = match (read, deny) {
        (true, false) => Phrase::RowPairedRead { plugin },
        (true, true) => Phrase::RowPairedNeverRead { plugin },
        (false, false) => Phrase::RowPairedChange { plugin },
        (false, true) => Phrase::RowPairedNeverChange { plugin },
    };
    (heading, scope)
}
