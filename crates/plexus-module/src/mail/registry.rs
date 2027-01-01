use std::{collections::BTreeSet, sync::Arc};

use plexus_core::{
    consent_card::{Declared, ElicitationRoute},
    github_identity::{PrefrontalRoutePeer, SubcPrefrontalRoutePeer},
    mail_limit::{Entry, OwnerState},
};
use plexus_mail::rule::{History, Rule, Version};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, Value};

pub(crate) const OWNER: &str = "entorhinal";
const CAPABILITY: &str = "mail-assignments/v1";
const MAX_PAGES: usize = 1_024;

pub(crate) trait Owner: PrefrontalRoutePeer {
    fn declaration(&self) -> Declared;
}

impl Owner for SubcPrefrontalRoutePeer {
    fn declaration(&self) -> Declared {
        self.declared_by(OWNER)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Feature {
    Advertised,
    Absent,
    Unread,
}

pub(super) struct Registry(pub Arc<dyn Owner>);

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SyncState {
    Current,
    Stale,
    Offline,
}

#[derive(Deserialize)]
struct Page<T> {
    sync_state: SyncState,
    log_position: String,
    next_cursor: Option<String>,
    #[serde(flatten)]
    rows: T,
}

#[derive(Deserialize)]
struct Restrictions {
    /// The group of computers whose list this is. Missing when there's no
    /// group, and from a register older than this member.
    fleet_id: Option<String>,
    restrictions: Vec<Restriction>,
}

#[derive(Deserialize)]
struct Restriction {
    agent_id: String,
    restriction_revision: String,
    broad_access_restricted: bool,
}

#[derive(Clone, PartialEq, Eq, Deserialize)]
pub(super) struct Assignment {
    pub agent_id: String,
    pub assignment_id: String,
    pub revision: String,
    pub address: String,
    pub source: String,
    pub computer_id: String,
    pub module_id: String,
}

impl Assignment {
    fn valid(&self) -> bool {
        !self.agent_id.is_empty() && !self.assignment_id.is_empty() && counter(&self.revision)
    }

    pub fn here(&self, computer_id: &str, module_id: &str) -> bool {
        self.source == "gmail" && self.computer_id == computer_id && self.module_id == module_id
    }
}

#[derive(Deserialize)]
pub(super) struct Access {
    sync_state: SyncState,
    pub log_position: String,
    residence: Option<String>,
    pub residence_revision: Option<String>,
    pub restriction_revision: String,
    pub broad_access_restricted: bool,
    pub assignments: Vec<AccessAssignment>,
}

#[derive(Deserialize)]
pub(super) struct AccessAssignment {
    #[serde(flatten)]
    pub row: Assignment,
    pub address_id: String,
    pub state: String,
    effective_ms: Option<i64>,
    rule: Rule,
    history: Vec<Version>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Residence {
    Here,
    Elsewhere,
    Wait,
}

impl Access {
    pub fn residence(&self) -> Residence {
        if !self.residence_revision.as_deref().is_some_and(counter) {
            return Residence::Wait;
        }
        match self.residence.as_deref() {
            Some("here") => Residence::Here,
            Some("elsewhere") => Residence::Elsewhere,
            _ => Residence::Wait,
        }
    }
}

impl AccessAssignment {
    pub fn history(&self) -> Option<History> {
        let mut versions = self.history.clone();
        let effective = self.effective_ms?;
        let start = versions.first().map_or(effective, |v| v.effective_ms);
        versions.push(Version {
            revision: self.row.revision.clone(),
            effective_ms: effective,
            until_ms: None,
            rule: self.rule.clone(),
        });
        History::new(self.row.address.clone(), start, versions)
    }
}

impl Registry {
    pub fn feature(&self) -> Feature {
        match self.0.declaration() {
            Declared::Read(provides) if provides.iter().any(|name| name == CAPABILITY) => {
                Feature::Advertised
            }
            Declared::Read(_) => Feature::Absent,
            Declared::Unread | Declared::Separately => Feature::Unread,
        }
    }

    /// The position is there only when the owner was current on every page.
    /// The state is that of a list with all its pages, and otherwise `Stale`.
    ///
    /// `group` is this computer's group. Right after a change of group the
    /// register can still hold the earlier one's list, which says nothing here.
    pub fn restrictions(&self, group: Option<&str>) -> (Vec<Entry>, Option<String>, OwnerState) {
        let mut entries = Vec::new();
        let mut previous = None;
        let read = self.pages::<Restrictions>("mail.restrictions", |page| {
            if page
                .fleet_id
                .as_deref()
                .zip(group)
                .is_some_and(|(theirs, ours)| theirs != ours)
            {
                return false;
            }
            for row in page.restrictions {
                if row.agent_id.is_empty()
                    || !counter(&row.restriction_revision)
                    || previous.as_ref().is_some_and(|id| id >= &row.agent_id)
                {
                    return false;
                }
                previous = Some(row.agent_id.clone());
                entries.push(Entry {
                    agent_id: row.agent_id,
                    restriction_revision: row.restriction_revision,
                    broad_access_restricted: row.broad_access_restricted,
                });
            }
            true
        });
        match read {
            Some((position, OwnerState::Current)) => (entries, Some(position), OwnerState::Current),
            Some((_, state)) => (entries, None, state),
            None => (entries, None, OwnerState::Stale),
        }
    }

    pub fn access(&self, agent_id: &str) -> Option<Access> {
        let access: Access = self.call("mail.access", json!({"agent_id":agent_id,"fresh":true}))?;
        let mut assignments = BTreeSet::new();
        (access.sync_state == SyncState::Current
            && counter(&access.log_position)
            && counter(&access.restriction_revision)
            && access.assignments.iter().all(|row| {
                row.row.valid()
                    && row.row.agent_id == agent_id
                    && !row.address_id.is_empty()
                    && assignments.insert(&row.row.assignment_id)
            }))
        .then_some(access)
    }

    pub fn ack(&self, row: &Entry) -> bool {
        self.call::<Value>(
            "mail.restriction_ack",
            json!({
                "agent_id": row.agent_id,
                "restriction_revision": row.restriction_revision,
            }),
        )
        .is_some_and(|reply| {
            reply["acked"] == true && reply["restriction_revision"] == row.restriction_revision
        })
    }

    fn call<T: DeserializeOwned>(&self, op: &str, params: Value) -> Option<T> {
        let mut response = self.0.call(op, params).ok()?;
        serde_json::from_value(response.as_object_mut()?.remove("result")?).ok()
    }

    fn pages<T: DeserializeOwned>(
        &self,
        op: &str,
        mut act: impl FnMut(T) -> bool,
    ) -> Option<(String, OwnerState)> {
        let mut position = None;
        let mut cursor = None;
        let mut cursors = BTreeSet::new();
        for _ in 0..MAX_PAGES {
            let params = cursor
                .as_ref()
                .map_or_else(|| json!({}), |cursor| json!({"cursor":cursor}));
            let page = self.call::<Page<T>>(op, params)?;
            // A partial restriction answer can only increase the local limit.
            // An active-assignment answer isn't used at all unless complete.
            if !counter(&page.log_position)
                || !act(page.rows)
                || page.sync_state == SyncState::Stale
            {
                return None;
            }
            let read = (
                page.log_position,
                if page.sync_state == SyncState::Current {
                    OwnerState::Current
                } else {
                    OwnerState::Offline
                },
            );
            if position.as_ref().is_some_and(|last| last != &read) {
                return None;
            }
            position = Some(read);
            let Some(next) = page.next_cursor else {
                return position;
            };
            if next.is_empty() || !cursors.insert(next.clone()) {
                return None;
            }
            cursor = Some(next);
        }
        None
    }
}

pub(super) fn counter(text: &str) -> bool {
    text.parse::<u64>()
        .is_ok_and(|value| value.to_string() == text)
}
