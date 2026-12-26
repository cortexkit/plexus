//! Permissions that a person signed in front of Plexus: on the card that installs a plugin, at the
//! switch on its page, or on the card of one call.
//!
//! They go through the guard like a delivered record, in the transaction of the installation, of
//! the switch or of the approval, so that they count at once. The same record also comes from Connected Devices,
//! and then changes nothing.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

use super::*;
use crate::fleet_guard::{draft_of, PluginDescription, SignedGrant};
use crate::storage::catalog_plugins::is_local_plugin;
use crate::storage::target_rules::SignableChoice;

/// One signed permission from the answer to an install card.
pub struct SignedAnswer {
    pub container: Vec<u8>,
    /// The plugins of its question that are being installed or updated now.
    pub packages: BTreeSet<String>,
}

/// What an answer says about shared permissions, beside the ticked Fonsos.
pub struct InstallAnswer<'a> {
    pub signed: Vec<SignedAnswer>,
    /// Every Fonso that could be ticked, by plugin.
    pub offered: BTreeMap<String, BTreeSet<String>>,
    /// When the question was drawn up. A permission from later isn't part of its answer.
    pub asked_at_ms: i64,
    pub moment: FleetMoment<'a>,
}

/// The records with an answer taken in, before anything is given or taken away.
pub(in crate::storage) struct TakenIn {
    document: Document,
    /// Fonso and plugin of each row that a record of the answer speaks about. It decides
    /// whether they get access, also when it doesn't count yet or not any more.
    covered: BTreeSet<(String, String)>,
}

impl TakenIn {
    pub(in crate::storage) fn covers(&self, agent_id: &str, package: &str) -> bool {
        self.covered
            .contains(&(agent_id.to_owned(), package.to_owned()))
    }
}

/// Why a signed permission from a page of an app wasn't taken. Nothing of it is kept then.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantRefused {
    /// It isn't exactly this permission, for this computer and its group.
    Invalid,
    NotInstalled,
    /// What was signed doesn't count here, or no longer: the plugin was updated, a person took
    /// the permission away since, or it was signed after a tap and that isn't enough here.
    Changed,
    /// Connected Devices hasn't given the key of the device that signed.
    SignerUnknown,
    /// This computer hasn't caught up with its group yet.
    CatchingUp,
    Full,
}

/// The signed permission that came with the answer to a card about one call.
#[derive(Clone, Copy)]
pub(crate) struct SignedChoice<'a> {
    pub containers: &'a [Vec<u8>],
    pub moment: FleetMoment<'a>,
}

/// What a person signs for a choice: everything in the payload except its id, which another
/// filing of the card can have changed.
pub(super) fn content(payload: &[u8]) -> Option<serde_json::Value> {
    let mut payload: serde_json::Value = serde_json::from_slice(payload).ok()?;
    payload.as_object_mut()?.remove("grant_id")?;
    Some(payload)
}

/// Whether the containers hold the permission that this choice offered, and nothing else.
fn is_offered(containers: &[Vec<u8>], offered: Option<&SignableChoice>) -> bool {
    let decoded = |text: &str| URL_SAFE_NO_PAD.decode(text).ok();
    let ([container], Some(offered)) = (containers, offered) else {
        return false;
    };
    // It has to be readable as a permission that Plexus issues, too.
    let signed = SignedGrant::read(container).and_then(|_| {
        let container: serde_json::Value = serde_json::from_slice(container).ok()?;
        content(&decoded(container["payload"].as_str()?)?)
    });
    signed.is_some() && signed == decoded(&offered.payload_b64url).and_then(|own| content(&own))
}

/// Whether a removal that counts here is dated after this permission was drawn up, and would take
/// it away again as soon as the person signs it. A removal from before that leaves it alone.
///
/// Without a document that can be read there's no removal to find, and the answer to the card is
/// checked again anyway.
pub(in crate::storage) fn is_overtaken_on_conn(
    conn: &Connection,
    offered: &SignableChoice,
) -> rusqlite::Result<bool> {
    let decoded = |text: &str| URL_SAFE_NO_PAD.decode(text).ok();
    let draft = decoded(&offered.record_b64url)
        .zip(decoded(&offered.payload_b64url))
        .and_then(|(record, payload)| draft_of(&record, &payload));
    let Some((draft, drawn_up_ms)) = draft else {
        return Ok(false);
    };
    let document = match Document::read(conn) {
        Ok(document) => document,
        Err(error) if is_unreadable(&error) => return Ok(false),
        Err(error) => return Err(error),
    };
    // Asked as of the moment in which it was drawn up, the guard names only later removals.
    let env = document.env(FleetMoment::at(drawn_up_ms));
    let counts_from = Guard::new(AnyRow).counts_from(&document.state, &draft, &env);
    Ok(counts_from.iter().any(Option::is_some))
}

impl Document {
    /// Whether this record is for this computer, in the group that it belongs to now.
    pub(super) fn is_addressed_by(&self, grant: &SignedGrant) -> bool {
        self.fleet_id.as_ref() == Some(&grant.fleet_id)
            && self
                .machine_id
                .as_ref()
                .is_some_and(|here| grant.computers.contains(here))
    }

    /// Let the guard take in a permission that has to count here at once. Nothing is saved yet.
    ///
    /// The caller looks at what is in effect after the step. The second value says why the
    /// permission is refused if it isn't there.
    pub(super) fn deliver_now(
        &self,
        guard: &Guard<PluginRules>,
        container: &[u8],
        grant_id: &str,
        moment: FleetMoment<'_>,
    ) -> Result<(Step<()>, GrantRefused), GrantRefused> {
        let step = match guard.record_deliver(&self.state, container, &self.env(moment)) {
            Ok(step) => step,
            Err(Refusal::StateFull) => return Err(GrantRefused::Full),
            Err(Refusal::RecordUnsettled) => return Err(GrantRefused::SignerUnknown),
            Err(refusal) => {
                tracing::warn!(
                    target: "governance",
                    %grant_id,
                    refusal_code = refusal.code(),
                    "a signed permission for a plugin was refused"
                );
                return Err(GrantRefused::Invalid);
            }
        };
        let outcome = step
            .answers
            .iter()
            .find(|answer| answer.record_id == grant_id);
        if outcome.is_some_and(|answer| answer.state == AnswerState::Waiting) {
            // With a good signature only the person's check is missing, so the app has to prepare
            // it again and hears then that it needs one.
            let state = step.state.as_ref().unwrap_or(&self.state);
            let proven = guard
                .record(state, grant_id, &self.env(moment))
                .is_some_and(|record| record.proven);
            return Err(if proven {
                GrantRefused::Changed
            } else {
                GrantRefused::SignerUnknown
            });
        }
        let never = outcome.is_some_and(|answer| {
            matches!(
                answer.reason.as_deref(),
                Some("row_unsupported" | "display_mismatch" | "signer_removed")
            )
        });
        let if_it_doesnt_count = if never {
            GrantRefused::Invalid
        } else {
            GrantRefused::Changed
        };
        Ok((step, if_it_doesnt_count))
    }
}

impl PlexusStore {
    /// Take in the permission that a person signed with the answer to a card, in the transaction
    /// that approves the call. Whatever is wrong with it, the call stays approved: the person
    /// said yes to this one, too. A permission that can't be checked yet, or for which a tap
    /// isn't enough any more, waits like any other.
    pub(in crate::storage) fn take_signed_choice_on_conn(
        &self,
        conn: &Connection,
        request_id: &str,
        signed: SignedChoice<'_>,
        offered: Option<&SignableChoice>,
    ) -> rusqlite::Result<()> {
        if !is_offered(signed.containers, offered) {
            tracing::warn!(
                target: "consent",
                %request_id,
                "the signed permission with a card's answer isn't the one that the card offered; it allowed this call only"
            );
            return Ok(());
        }
        let mut document = match Document::read(conn) {
            Ok(document) => document,
            Err(error) if is_unreadable(&error) => {
                tracing::error!(
                    target: "governance",
                    %error,
                    "shared permissions can't be read; a card's answer allowed one call only"
                );
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        let guard = Guard::new(PluginRules::new(described_plugins_on_conn(conn)?));
        let env = document.env(signed.moment);
        let step = match guard.record_deliver(&document.state, &signed.containers[0], &env) {
            Ok(step) => step,
            Err(refusal) => {
                tracing::warn!(
                    target: "consent",
                    %request_id,
                    refusal_code = refusal.code(),
                    "the signed permission with a card's answer was refused; it allowed this call only"
                );
                return Ok(());
            }
        };
        if let Some(state) = step.state {
            document.state = state;
            document.save(conn)?;
        }
        if let Some(in_effect) = step.in_effect {
            fleet_allows::follow_on_conn(
                self,
                conn,
                &in_effect.rows,
                guard.rules(),
                &retired_on_conn(conn)?,
                signed.moment.now_ms,
            )?;
        }
        // The next step tells the other computers what became of it, and gives notice of
        // whatever else has changed since the last one.
        self.wake_fleet_recheck();
        Ok(())
    }

    /// Take in the signed permissions of an install card. The plugins are installed already.
    /// A record that can't be taken is logged and never stops the installation.
    pub(in crate::storage) fn take_signed_answer_on_conn(
        &self,
        conn: &Connection,
        answer: &InstallAnswer<'_>,
    ) -> rusqlite::Result<Option<TakenIn>> {
        let mut document = match Document::read(conn) {
            Ok(document) => document,
            Err(error) if is_unreadable(&error) => {
                tracing::error!(
                    target: "governance",
                    %error,
                    "shared permissions can't be read; an install card's answer counts only here"
                );
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        let guard = Guard::new(PluginRules::new(described_plugins_on_conn(conn)?));
        let mut covered = BTreeSet::new();
        for signed in &answer.signed {
            let Some(grant) = SignedGrant::read(&signed.container).filter(|grant| {
                grant
                    .pairs
                    .iter()
                    .any(|(_, package)| signed.packages.contains(package))
            }) else {
                tracing::warn!(
                    target: "governance",
                    "a signed permission of an install card isn't about its plugins; it is ignored"
                );
                continue;
            };
            let step = guard.record_deliver(
                &document.state,
                &signed.container,
                &document.env(answer.moment),
            );
            let step = match step {
                Ok(step) => step,
                Err(refusal) => {
                    tracing::warn!(
                        target: "governance",
                        grant_id = %grant.id,
                        refusal_code = refusal.code(),
                        "a signed permission of an install card was refused; it doesn't count"
                    );
                    // Nobody could check this record's signer either. The guard keeps only the
                    // first of two such records with one id, and that was another one.
                    if refusal == Refusal::RecordUnsettled {
                        covered.extend(grant.pairs);
                    }
                    continue;
                }
            };
            if let Some(waiting) = step
                .answers
                .iter()
                .find(|answer| answer.record_id == grant.id && answer.state == AnswerState::Waiting)
            {
                tracing::warn!(
                    target: "governance",
                    grant_id = %grant.id,
                    detail = %waiting.reason.as_deref().unwrap_or_default(),
                    "a signed permission of an install card doesn't count yet; its Fonsos wait"
                );
            }
            if let Some(state) = step.state {
                document.state = state;
            }
            covered.extend(grant.pairs);
        }
        Ok(Some(TakenIn { document, covered }))
    }

    /// Let the records with the answer count, once the installation has given its own grants.
    ///
    /// `unticked` are the Fonsos, by plugin, that the person could have ticked and didn't. One
    /// that a shared permission already lets use the plugin loses it on this computer: the
    /// question was about this installation.
    pub(in crate::storage) fn follow_signed_answer_on_conn(
        &self,
        conn: &Connection,
        taken: TakenIn,
        unticked: &BTreeMap<String, BTreeSet<String>>,
        answer: &InstallAnswer<'_>,
    ) -> rusqlite::Result<Followed> {
        let moment = answer.moment;
        let mut document = taken.document;
        let guard = Guard::new(PluginRules::new(described_plugins_on_conn(conn)?));
        let in_effect = guard
            .recheck(&document.state, &document.env(moment))
            .in_effect
            .unwrap_or_default();
        let mut leaving = BTreeMap::<String, BTreeSet<String>>::new();
        for pair in allowed_pairs(in_effect, guard.rules()) {
            // One dated later than now is from a wrong clock, and nothing says that the person
            // gave it after the question.
            let granted_at_ms = pair.granted_at_ms(guard.rules());
            if !pair.paused
                && (granted_at_ms <= answer.asked_at_ms || granted_at_ms > moment.now_ms)
                && unticked
                    .get(&pair.package)
                    .is_some_and(|agents| agents.contains(&pair.agent_id))
            {
                leaving
                    .entry(pair.package)
                    .or_default()
                    .insert(pair.agent_id);
            }
        }
        for (package, agents) in &leaving {
            document.remove(conn, &guard, agents, package, Scope::ThisComputer, moment)?;
        }
        let step = guard.recheck(&document.state, &document.env(moment));
        let (_, followed) =
            self.apply_step_on_conn(conn, &mut document, guard.rules(), step, true, moment)?;
        Ok(followed)
    }

    /// Take in the permission that a person signed at the switch on a plugin's page. It's taken
    /// whole or not at all: a refusal leaves the store as it was.
    pub fn fleet_take_grant(
        &self,
        container: &[u8],
        agent_id: &str,
        package: &str,
        moment: FleetMoment<'_>,
    ) -> Result<Result<FleetStep, GrantRefused>, StoreError> {
        let Some(grant) = SignedGrant::read(container).filter(|grant| {
            !is_local_plugin(package)
                && !grant.others
                && grant.pairs == [(agent_id.to_owned(), package.to_owned())]
        }) else {
            return Ok(Err(GrantRefused::Invalid));
        };
        self.fleet_write(|conn| {
            let mut document = Document::read(conn)?;
            if !document.is_addressed_by(&grant) {
                return Ok(Err(GrantRefused::Invalid));
            }
            let guard = Guard::new(PluginRules::new(described_plugins_on_conn(conn)?));
            if !guard.rules().installed.contains_key(package) {
                return Ok(Err(GrantRefused::NotInstalled));
            }
            let (step, if_it_doesnt_count) =
                match document.deliver_now(&guard, container, &grant.id, moment) {
                    Ok(delivered) => delivered,
                    Err(refused) => return Ok(Err(refused)),
                };
            let in_effect = step.in_effect.clone().unwrap_or_default();
            let counts = allowed_pairs(in_effect, guard.rules())
                .into_iter()
                .find(|pair| {
                    pair.agent_id == agent_id
                        && pair.package == package
                        && pair.grants.iter().any(|(id, _)| *id == grant.id)
                });
            match counts {
                Some(pair) if pair.paused => return Ok(Err(GrantRefused::CatchingUp)),
                Some(_) if !retired_on_conn(conn)?.contains(agent_id) => {}
                _ => return Ok(Err(if_it_doesnt_count)),
            }
            let applied =
                self.apply_step_on_conn(conn, &mut document, guard.rules(), step, false, moment)?;
            Ok(Ok(document.stepped(conn, &guard, applied, moment)?))
        })
    }

    /// The group and the id of this computer, as the records know them, when a record that is
    /// signed now would count here at once. Not while this computer has to catch up first.
    pub fn fleet_place_here(&self, now: i64) -> Result<Option<(String, String)>, StoreError> {
        self.inner.with_read(|conn| {
            let document = Document::read(conn)?;
            let moment = FleetMoment::at(now);
            let paused = Guard::new(AnyRow).paused(&document.state, &document.env(moment));
            Ok(document
                .fleet_id
                .zip(document.machine_id)
                .filter(|_| !paused))
        })
    }

    /// The first time each draft row would survive the removals this computer knows about.
    pub(crate) fn fleet_counts_from(
        &self,
        draft: &cortexkit_fleet_guard::Draft,
        now_ms: i64,
    ) -> Result<Vec<Option<u64>>, StoreError> {
        self.inner.with_read(|conn| {
            let document = Document::read(conn)?;
            let env = document.env(FleetMoment::at(now_ms));
            Ok(Guard::new(AnyRow).counts_from(&document.state, draft, &env))
        })
    }

    /// The Fonsos that shared permissions let use these plugins as soon as they're installed
    /// here at exactly these versions, by package.
    pub fn fleet_holders_of(
        &self,
        plugins: &[&PluginDescription],
        now: i64,
    ) -> Result<BTreeMap<String, BTreeSet<String>>, StoreError> {
        let described = plugins
            .iter()
            .map(|plugin| (plugin.package().to_owned(), plugin.as_installed()))
            .collect();
        self.inner.with_read(|conn| {
            let document = Document::read(conn)?;
            let retired = retired_on_conn(conn)?;
            let guard = Guard::new(PluginRules::new(described));
            let moment = FleetMoment::at(now);
            let in_effect = guard
                .recheck(&document.state, &document.env(moment))
                .in_effect
                .unwrap_or_default();
            let mut holders = BTreeMap::<String, BTreeSet<String>>::new();
            for pair in allowed_pairs(in_effect, guard.rules()) {
                if !pair.paused && !retired.contains(&pair.agent_id) {
                    holders
                        .entry(pair.package)
                        .or_default()
                        .insert(pair.agent_id);
                }
            }
            Ok(holders)
        })
    }
}
