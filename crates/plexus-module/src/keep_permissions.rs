//! "Keep these permissions?": the card about permissions from before this computer had others.
//!
//! Somebody has CortexKit on one computer and lets some Fonsos use plugins. When a second
//! computer joins, those permissions count on the first one only. One card asks about them, and
//! one "Verify it's you" makes them count on both.
//!
//! A task of its own files the card, files it again when something on it changes, reads its
//! answer and takes in what was signed. All of that follows from the store's rows
//! (`store/fleet_guard/keeping.rs` in `plexus-core`), so a restart files nothing twice and loses
//! no answer. In memory are only the times: when a failed call is tried again, and since when the
//! card would say something else.

use super::*;
use crate::card_retries::Retries;
use crate::fleet_guard::writing::{self, Standing};
use plexus_core::clock::wait_is_over;
use plexus_core::consent_card::keep::{
    dedup_key, KeepCardState, KEEP_CARD_RECORDS, LONG_KEEP_CARD_RECORDS,
};
use plexus_core::consent_card::{ConsentCards, ElicitationCallError};
use plexus_core::fleet_guard::PlaceForRecords;
use plexus_core::storage::fleet_guard::{KeepAnswer, KeepCard};
use std::time::Duration;

/// How often an open card is read although no event said that it was answered.
const CARD_CHECK_MS: i64 = 60_000;
/// How long everything has to stay as it is before a card is filed. Computers often join one
/// after the other, and the person's card must not change under their finger.
const QUIET_MS: i64 = 60_000;
/// How often the task looks when nothing is open.
const LOOK_MS: i64 = 60 * 60 * 1_000;
/// Approvals says this when a record waits on another card or was approved already.
const CONFLICT: &str = "elicitation_request_conflict";

/// The task's memory between two passes.
#[derive(Default)]
pub(crate) struct Follow {
    retries: Retries,
    read_at: Option<i64>,
    /// What a new card would say, and since when it would say exactly that.
    planned: Option<(String, i64)>,
    /// The last word on whether a card may have more than [`KEEP_CARD_RECORDS`] permissions.
    long_cards: bool,
}

fn log_store_failure(error: &cortexkit_store::StoreError) {
    tracing::warn!(
        target: "storage",
        %error,
        "the permissions to keep on all computers could not be read or saved"
    );
}

fn card_key(card: &KeepCard) -> String {
    format!("card:{}", card.card_no)
}

impl Follow {
    fn failed(&mut self, key: &str, step: &str, error: &ElicitationCallError, now: i64) {
        if self.retries.wait(key, now) {
            tracing::warn!(
                target: "consent",
                operation = step,
                refusal_code = %error.code(),
                "a card about permissions to keep could not be followed; retrying with backoff"
            );
        }
    }

    /// Bring Approvals and the records up to what the store says. `read` also asks for the
    /// answers of open cards. Returns when to look again without being woken.
    pub(crate) fn pass(&mut self, state: &ModuleState, read: bool, now: i64) -> Duration {
        let read = read
            || self
                .read_at
                .is_none_or(|at| wait_is_over(at, CARD_CHECK_MS, now));
        if read {
            self.read_at = Some(now);
        }
        let next_ms = match self.follow(state, read, now) {
            Ok(next_ms) => next_ms,
            Err(error) => {
                log_store_failure(&error);
                CARD_CHECK_MS
            }
        };
        let next = Duration::from_millis(next_ms.clamp(1, LOOK_MS) as u64);
        self.retries.next(now).map_or(next, |retry| retry.min(next))
    }

    fn follow(
        &mut self,
        state: &ModuleState,
        read: bool,
        now: i64,
    ) -> Result<i64, cortexkit_store::StoreError> {
        let Some(cards) = state.runtime.engine.consent_card_client() else {
            return Ok(LOOK_MS);
        };
        let store = state.store();
        let standing = writing::standing(state);
        for card in store.keep_cards()? {
            self.follow_card(state, cards, &card, &standing, read, now)?;
        }
        self.take_in(state, now)?;
        let next_ms = match &standing {
            Standing::In { place, here } => self.ask(state, cards, place, here, now)?,
            Standing::Waits | Standing::Alone => {
                self.planned = None;
                LOOK_MS
            }
        };
        let open = !store.keep_cards()?.is_empty() || !store.keep_to_take()?.is_empty();
        Ok(if open {
            next_ms.min(CARD_CHECK_MS)
        } else {
            next_ms
        })
    }

    /// Read one card, or close it when nobody can say yes to it any more.
    fn follow_card(
        &mut self,
        state: &ModuleState,
        cards: &ConsentCards,
        card: &KeepCard,
        standing: &Standing,
        read: bool,
        now: i64,
    ) -> Result<(), cortexkit_store::StoreError> {
        let store = state.store();
        let key = card_key(card);
        if !self.retries.due(&key, now) {
            return Ok(());
        }
        let current = store.fleet_last_group()?;
        let is_dead =
            matches!(standing, Standing::Alone) || current.as_ref() != Some(&card.fleet_id);
        let Some(card_id) = &card.card_id else {
            return self.find_card(state, cards, card, now);
        };
        let answer = if is_dead {
            cards.close_keep_card(card_id, &card.grants).map(Some)
        } else if read {
            cards
                .keep_card(card_id, &card.grants)
                .map(|state| match state {
                    KeepCardState::Open => None,
                    KeepCardState::Settled(answer) => Some(answer),
                })
        } else {
            return Ok(());
        };
        match answer {
            Ok(None) => self.retries.remove(&key),
            Ok(Some(answer)) => {
                self.retries.remove(&key);
                store.keep_card_answered(card.card_no, &answer, now)?;
            }
            Err(error) => self.failed(&key, "read", &error, now),
        }
        Ok(())
    }

    /// The filing of this card got no answer, or this program stopped before it could write the
    /// answer down. Approvals may have the card all the same.
    fn find_card(
        &mut self,
        state: &ModuleState,
        cards: &ConsentCards,
        card: &KeepCard,
        now: i64,
    ) -> Result<(), cortexkit_store::StoreError> {
        let key = card_key(card);
        let dedup_key = dedup_key(&card.fleet_id, &writing::here(state));
        match cards.find_keep_card(&dedup_key, &card.grants) {
            Ok(found) => {
                self.retries.remove(&key);
                match found {
                    Some(card_id) => {
                        // Its answer is read in the next pass, like that of any other card.
                        self.read_at = None;
                        state.store().keep_card_filed(card.card_no, &card_id, now)
                    }
                    // Drawing up a new one is better than sending the old one: by now it may
                    // have to say something else.
                    None => {
                        state
                            .store()
                            .keep_card_answered(card.card_no, &KeepAnswer::Closed, now)
                    }
                }
            }
            Err(error) => {
                self.failed(&key, "find", &error, now);
                Ok(())
            }
        }
    }

    /// Take in what the person signed, one record after the other.
    fn take_in(
        &mut self,
        state: &ModuleState,
        now: i64,
    ) -> Result<(), cortexkit_store::StoreError> {
        for grant_id in state.store().keep_to_take()? {
            let key = format!("take:{grant_id}");
            if !self.retries.due(&key, now) {
                continue;
            }
            match writing::take_kept(state, &grant_id)? {
                Ok(_) => self.retries.remove(&key),
                Err(refused) => {
                    if self.retries.wait(&key, now) {
                        tracing::info!(
                            target: "governance",
                            %grant_id,
                            detail = ?refused,
                            "a signed permission to keep can't be taken in yet; retrying with backoff"
                        );
                    }
                }
            }
        }
        Ok(())
    }

    /// File a card, or file it again, if there is something to ask. Returns when to look again.
    fn ask(
        &mut self,
        state: &ModuleState,
        cards: &ConsentCards,
        place: &PlaceForRecords,
        here: &str,
        now: i64,
    ) -> Result<i64, cortexkit_store::StoreError> {
        const KEY: &str = "ask";
        let store = state.store();
        // The list is written in the moment when a card could be filed for the first time.
        // Nothing that comes later belongs on it.
        if !store.keep_is_listed(&place.fleet_id)? && !self.can_ask(cards, now) {
            return Ok(LOOK_MS);
        }
        let Some(list) = store.keep_list(place, now)? else {
            return Ok(LOOK_MS);
        };
        if list.is_over(now) {
            self.planned = None;
            store.keep_give_up(&place.fleet_id, &list)?;
            return Ok(LOOK_MS);
        }
        let look_ms = list.next_later_ms().map_or(LOOK_MS, |from_ms| {
            from_ms.saturating_sub(now).clamp(1, LOOK_MS)
        });
        let open = list.open_card();
        if open.is_some_and(|card| card.card_id.is_none()) {
            // It isn't known yet whether this one was filed.
            return Ok(CARD_CHECK_MS);
        }
        let names = cards.fonso_names(&list.agents());
        let mut wanted = list.wanted(&names, LONG_KEEP_CARD_RECORDS);
        if wanted.len() > KEEP_CARD_RECORDS && !self.can_be_long(cards) {
            wanted = list.wanted(&names, KEEP_CARD_RECORDS);
        }
        let content = list.content(&wanted);
        if wanted.is_empty() && open.is_none()
            || list.shown().as_ref() == Some(&content)
            || list.card_ends_soon(now)
        {
            self.planned = None;
            return Ok(look_ms);
        }
        let since = match &self.planned {
            // A time later than now was noted while the clock was wrong. The wait
            // begins again.
            Some((planned, since)) if *planned == content => (*since).min(now),
            _ => now,
        };
        self.planned = Some((content, since));
        let wait_ms = (since + QUIET_MS)
            .max(list.not_before_ms.filter(|_| open.is_none()).unwrap_or(now))
            - now;
        if wait_ms > 0 {
            return Ok(wait_ms);
        }
        if !self.retries.due(KEY, now) {
            return Ok(LOOK_MS);
        }
        if wanted.is_empty() {
            if let Some((card, id)) = open.and_then(|card| Some((card, card.card_id.as_ref()?))) {
                match cards.close_keep_card(id, &card.grants) {
                    Ok(answer) => {
                        self.retries.remove(KEY);
                        self.planned = None;
                        store.keep_card_answered(card.card_no, &answer, now)?;
                    }
                    Err(error) => self.failed(KEY, "close", &error, now),
                }
            }
            return Ok(CARD_CHECK_MS);
        }
        if !self.can_ask(cards, now) {
            return Ok(LOOK_MS);
        }
        let shared = &state.runtime.fleet_guard;
        let draft = store.keep_draft_card(place, &wanted, now, &mut || shared.new_record_id())?;
        let Some(draft) = draft else {
            return Ok(CARD_CHECK_MS);
        };
        match cards.file_keep_card(&dedup_key(&place.fleet_id, here), &draft) {
            Ok(card_id) => {
                self.retries.remove(KEY);
                self.planned = None;
                store.keep_card_filed(draft.card_no, &card_id, now)?;
            }
            Err(error) => {
                if error.code() == CONFLICT {
                    // The person has just answered the open card.
                    store.keep_card_answered(draft.card_no, &KeepAnswer::Closed, now)?;
                }
                self.failed(KEY, "file", &error, now);
            }
        }
        // The card that this one replaced may have been answered at the last moment, and then
        // that answer counts.
        self.read_at = None;
        Ok(if open.is_some() { 1 } else { CARD_CHECK_MS })
    }

    /// Whether the card may have more permissions than every version can show. When nobody can
    /// say it now, the last answer stands, so that an open card doesn't change for it.
    fn can_be_long(&mut self, cards: &ConsentCards) -> bool {
        if let Ok(can_be_long) = cards.takes_long_keep_cards() {
            self.long_cards = can_be_long;
        }
        self.long_cards
    }

    /// Whether Approvals takes such a card now, and every app that looked lately can show it.
    fn can_ask(&mut self, cards: &ConsentCards, now: i64) -> bool {
        const KEY: &str = "apps";
        if !cards.takes_keep_cards() || !self.retries.due(KEY, now) {
            return false;
        }
        match cards.apps_show_keep_cards() {
            Ok(can_show) => {
                self.retries.remove(KEY);
                can_show
            }
            Err(error) => {
                self.failed(KEY, "app_features", &error, now);
                false
            }
        }
    }
}

pub(crate) fn spawn(
    state: Arc<ModuleState>,
    mut stop: mpsc::Receiver<()>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut follow = Follow::default();
        // Answers given while this program was away have to be read first.
        let mut read = true;
        loop {
            let shared = &state.runtime.fleet_guard;
            let next = blocking_section(|| follow.pass(&state, read, shared.now_ms()));
            read = tokio::select! {
                _ = stop.recv() => return,
                () = shared.place_changed() => false,
                () = state.runtime.keep_card_settled.notified() => true,
                () = tokio::time::sleep(next) => false,
            };
        }
    })
}
