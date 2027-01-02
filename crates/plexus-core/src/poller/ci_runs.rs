//! Bounded, multi-action CI polling. The cursor tracks attempts, not pages:
//! rereading a whole attempt is safe because completed objects have semantic keys.

use super::*;
use crate::event_key::{ci_job_event, PolledCi};
use crate::storage::event_outbox::{QuotaAdmission, QuotaRequest};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};

const RUN_READ: &str = "get_workflow_run";
const JOBS_READ: &str = "list_jobs_for_workflow_run_attempt";
const RUN_EVENT: &str = crate::event_key::GITHUB_CI_RUN_COMPLETED;
const REQUEST_CAP: usize = 8;
const CI_PAGE_SIZE: u64 = 100;
const AGE_FLOOR_MS: i64 = (7 * 24 - 1) * 60 * 60 * 1000;
const OPEN_ATTEMPT_LIMIT: usize = 4096;
/// How long after a run's end its failed job may still arrive by webhook before
/// the jobs are read.
const MISSING_JOB_DELAY_MS: i64 = 3 * 60 * 1000;
/// Stands in [`OpenAttempt::checked`] for an attempt that ended already and
/// whose jobs are to be read once, because its webhook came without a failed
/// job. It sorts first. A field of its own would be clearer, but another
/// computer with an older version can take the watch over, and that refuses a
/// cursor with a field it doesn't know. An entry with this value it removes,
/// as it does with every attempt whose run is stored, and the watch goes on.
const JOBS_MISSING: i64 = -1;

static CI_POLLS_DEFERRED: AtomicU64 = AtomicU64::new(0);
static RUNS_VANISHED: AtomicU64 = AtomicU64::new(0);
static RUNS_EXPIRED: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
thread_local! {
    // Count actual admission calls, including refusals that write no row.
    // Polls run on the caller's thread, so parallel tests cannot share the count.
    static CI_QUOTA_ADMISSION_CALLS: Cell<usize> = const { Cell::new(0) };
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CiCursor {
    #[serde(default)]
    scanned_through_ms: Option<i64>,
    #[serde(default)]
    pinned: BTreeMap<String, String>,
    #[serde(default)]
    open: BTreeMap<String, OpenAttempt>,
    #[serde(default)]
    rescan_from_ms: Option<i64>,
    #[serde(default)]
    rescan_to_ms: Option<i64>,
    #[serde(default)]
    rescan_page: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, try_from = "StoredOpenAttempt")]
struct OpenAttempt {
    created: i64,
    repo: i64,
    #[serde(skip_serializing_if = "never_checked")]
    checked: i64,
}

impl OpenAttempt {
    fn jobs_missing(&self) -> bool {
        self.checked == JOBS_MISSING
    }
}

fn never_checked(checked: &i64) -> bool {
    *checked == 0
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum StoredOpenAttempt {
    Compact {
        created: i64,
        repo: i64,
        #[serde(default)]
        checked: i64,
    },
    Legacy {
        created_at: String,
        last_checked_ms: i64,
        run: LegacyRun,
    },
}

#[derive(Deserialize)]
struct LegacyRun {
    // Older cursors also saved the branch, event and pull requests. The
    // attempt endpoint supplies those again before any event is built.
    repository_id: i64,
}

impl TryFrom<StoredOpenAttempt> for OpenAttempt {
    type Error = &'static str;

    fn try_from(stored: StoredOpenAttempt) -> Result<Self, Self::Error> {
        Ok(match stored {
            StoredOpenAttempt::Compact {
                created,
                repo,
                checked,
            } => Self {
                created,
                repo,
                checked,
            },
            StoredOpenAttempt::Legacy {
                created_at,
                last_checked_ms,
                run,
            } => Self {
                created: iso8601::parse_to_millis(&created_at).ok_or("invalid creation time")?,
                repo: run.repository_id,
                checked: last_checked_ms,
            },
        })
    }
}

fn attempt_ids(key: &str) -> Option<(i64, i64)> {
    let (run, attempt) = key.split_once(':')?;
    let (run, attempt) = (run.parse().ok()?, attempt.parse().ok()?);
    (run > 0 && attempt > 0).then_some((run, attempt))
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RunMetadata {
    run_id: i64,
    run_attempt: i64,
    head_branch: Option<String>,
    pull_requests: Vec<Value>,
    event: String,
    repository_id: i64,
}

struct CiCycle<'a> {
    base: &'a Value,
    from: i64,
    floor: i64,
    now: i64,
    used: &'a mut usize,
    gaps: &'a mut Vec<PollGapInput<'static>>,
}

struct CiProgress {
    events: Vec<CiEvent>,
    examined: usize,
    dropped: Vec<(String, DropReason)>,
    vanished: u64,
    expired: u64,
}

struct CiEvent {
    vendor_id: String,
    payload: Value,
    activity_at_ms: i64,
    item_kind: &'static str,
    event_name: &'static str,
    key: String,
    repo_id: i64,
    headers: EventHeaders,
    /// For jobs, the run values their v2 envelope carries. The values come
    /// from the run read in the same cycle and are deliberately not stored in
    /// `RunMetadata`, which is part of each job's v1 body.
    ci_run: Option<crate::event_envelope::CiRunAttribution>,
}

// A 404 is local to one open attempt, unlike every other read failure.
enum ReadFailure {
    Vanished,
    Cycle(PollCycle),
}

fn timestamp(body: &Value, field: &str) -> Option<i64> {
    iso8601::parse_to_millis(body.get(field)?.as_str()?)
}

fn metadata(run: &Value) -> Option<RunMetadata> {
    Some(RunMetadata {
        run_id: run.get("id")?.as_i64().filter(|id| *id > 0)?,
        run_attempt: run.get("run_attempt")?.as_i64().filter(|id| *id > 0)?,
        head_branch: match run.get("head_branch")? {
            Value::Null => None,
            Value::String(branch) => Some(branch.clone()),
            _ => return None,
        },
        pull_requests: run.get("pull_requests")?.as_array()?.clone(),
        event: run.get("event")?.as_str()?.to_owned(),
        repository_id: run
            .pointer("/repository/id")?
            .as_i64()
            .filter(|id| *id > 0)?,
    })
}

fn run_key(run: &Value, meta: &RunMetadata) -> Result<Option<String>, ()> {
    run.get("conclusion")
        .ok_or(())?
        .as_str()
        .map(|conclusion| {
            crate::event_key::derive_event_key(
                RUN_EVENT,
                &json!({
                    "repo_id":meta.repository_id, "run_id":meta.run_id,
                    "run_attempt":meta.run_attempt, "conclusion":conclusion,
                }),
            )
            .map_err(|_| ())
        })
        .transpose()
}

fn page(mut body: Value, field: &str) -> Option<(u64, Vec<Value>)> {
    let count = body.get("total_count")?.as_u64()?;
    match body.get_mut(field)?.take() {
        Value::Array(items) => Some((count, items)),
        _ => None,
    }
}

/// The vendor got the read but gave no usable answer, as GitHub's 502 for the jobs of one run that
/// lasted for hours. The attempt stays open and is read again, and the others go on meanwhile.
fn unanswered(cycle: &PollCycle) -> bool {
    matches!(cycle, PollCycle::Inconclusive { code } if code == "outcome_unknown")
}

impl CiCursor {
    /// Read this attempt again after the others.
    fn put_behind(&mut self, key: &str, now: i64, position: usize) {
        let attempt = self.open.get_mut(key).expect("open attempt");
        if !attempt.jobs_missing() {
            attempt.checked = now.saturating_add(position as i64 + 1);
        }
    }
}

fn bound_open_attempts(cursor: &mut CiCursor) -> Vec<i64> {
    let excess = cursor.open.len().saturating_sub(OPEN_ATTEMPT_LIMIT);
    if excess == 0 {
        return Vec::new();
    }
    let mut oldest = cursor
        .open
        .iter()
        .map(|(key, attempt)| (attempt.created, key.clone()))
        .collect::<Vec<_>>();
    oldest.sort();
    oldest
        .into_iter()
        .take(excess)
        .map(|(created, key)| {
            cursor.open.remove(&key);
            created
        })
        .collect()
}

fn completed_conclusion(body: &Value) -> Option<&str> {
    (body.get("status")?.as_str()? == "completed")
        .then(|| body.get("conclusion")?.as_str())
        .flatten()
}

impl<C, T> Poller<C, T>
where
    C: CredentialSource + ?Sized + 'static,
    T: Transport + ?Sized + 'static,
{
    /// Process-lifetime CI counters, including direct/manual polls.
    pub fn ci_metrics() -> Value {
        json!({"ci_polls_deferred":CI_POLLS_DEFERRED.load(Ordering::Relaxed),
            "runs_vanished":RUNS_VANISHED.load(Ordering::Relaxed),
            "runs_expired":RUNS_EXPIRED.load(Ordering::Relaxed)})
    }

    fn ci_vendor_failure(
        &self,
        principal: &str,
        sub: &TriggerSubscription,
        code: String,
    ) -> PollCycle {
        self.vendor_failure_cycle(principal, &sub.subscription_id, code)
    }

    // Authorize each page read separately and record each dispatch. Before
    // calling this helper, the cycle reserves its vendor-request allowance.
    // Use `governed_read` and `read_failure_cycle` like other subscription polls.
    // Only CI treats an allowed 404 as a tracked run attempt that disappeared.
    #[allow(clippy::too_many_arguments)]
    fn ci_read(
        &self,
        principal: &str,
        sub: &TriggerSubscription,
        action: &str,
        pin: &str,
        args: Value,
        used: &mut usize,
        allow_404: bool,
    ) -> Result<Value, ReadFailure> {
        if *used >= REQUEST_CAP {
            return Err(ReadFailure::Cycle(PollCycle::Inconclusive {
                code: "ci_request_cap_exhausted".into(),
            }));
        }
        *used += 1;
        match governed_read(
            &self.engine,
            principal,
            &sub.connection_id,
            action,
            args,
            &sub.subscription_id,
            pin,
        ) {
            Ok(Some(body)) => Ok(body),
            // Transports represent an empty successful HTTP body as JSON null,
            // not `None`. Reject a missing body too: neither supplies a CI page.
            Ok(None) => Err(ReadFailure::Cycle(self.ci_vendor_failure(
                principal,
                sub,
                RESPONSE_SHAPE_INVALID.into(),
            ))),
            Err(GovernedReadFailure::VendorFailed { code, .. })
                if allow_404 && code == "http_404" =>
            {
                Err(ReadFailure::Vanished)
            }
            Err(failure) => Err(ReadFailure::Cycle(self.read_failure_cycle(
                principal,
                &sub.subscription_id,
                failure,
            ))),
        }
    }

    pub(crate) fn waiting_for_ci_quota(&self, subscription_id: &str, now: i64) -> bool {
        self.ci_quota_waits
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .get(subscription_id)
            .is_some_and(|until| now < *until)
    }

    fn discover_ci_runs(
        &self,
        principal: &str,
        sub: &TriggerSubscription,
        cursor: &mut CiCursor,
        window: CiCycle<'_>,
    ) -> Result<Vec<Value>, PollCycle> {
        let CiCycle {
            base,
            from,
            floor,
            now,
            used,
            gaps,
        } = window;
        let invalid = || self.ci_vendor_failure(principal, sub, RESPONSE_SHAPE_INVALID.into());
        let (total, mut discovered) = {
            let mut args = base.clone();
            args["created"] = json!(format!(">={}", iso8601::format_millis(from)));
            args["page"] = json!(1);
            let body = match self.ci_read(
                principal,
                sub,
                &sub.action,
                &sub.schema_hash,
                args,
                used,
                false,
            ) {
                Ok(body) => body,
                Err(ReadFailure::Cycle(cycle)) => return Err(cycle),
                Err(ReadFailure::Vanished) => unreachable!(),
            };
            let Some((count, runs)) = page(body, "workflow_runs") else {
                return Err(invalid());
            };
            (count, runs)
        };
        if total > discovered.len() as u64 {
            let Some(oldest) = discovered
                .iter()
                .map(|run| timestamp(run, "created_at"))
                .collect::<Option<Vec<_>>>()
                .and_then(|times| times.into_iter().min())
            else {
                return Err(invalid());
            };
            gaps.push(PollGapInput {
                from_ms: from,
                to_ms: oldest,
                reason: "ci_runs_page_cap",
            });
        }
        // GitHub filters by original creation time, not rerun activity. Walk a
        // fixed recent window one page per cycle, within the same reservation.
        // Freeze both bounds until the rotation finishes so advancing time does
        // not remove older runs from beneath a saved page number.
        let rescan_from = *cursor.rescan_from_ms.get_or_insert(floor);
        let rescan_to = *cursor.rescan_to_ms.get_or_insert(now);
        let rescan_page = cursor.rescan_page.max(1);
        let mut args = base.clone();
        args["created"] = json!(format!(
            "{}..{}",
            iso8601::format_millis(rescan_from),
            iso8601::format_millis(rescan_to)
        ));
        args["page"] = json!(rescan_page);
        let body = match self.ci_read(
            principal,
            sub,
            &sub.action,
            &sub.schema_hash,
            args,
            used,
            false,
        ) {
            Ok(body) => body,
            Err(ReadFailure::Cycle(cycle)) => return Err(cycle),
            Err(ReadFailure::Vanished) => unreachable!(),
        };
        let Some((rescan_count, runs)) = page(body, "workflow_runs") else {
            return Err(invalid());
        };
        // GitHub's filtered list endpoint exposes at most 1,000 results. Make
        // that coverage limit visible rather than paging beyond its contract.
        if rescan_count > 1_000 && rescan_page == 10 {
            gaps.push(PollGapInput {
                from_ms: rescan_from,
                to_ms: rescan_to,
                reason: "ci_runs_page_cap",
            });
        }
        discovered.extend(runs);
        if rescan_page.saturating_mul(CI_PAGE_SIZE) >= rescan_count.min(1_000) {
            cursor.rescan_page = 1;
            cursor.rescan_from_ms = None;
            cursor.rescan_to_ms = None;
        } else {
            cursor.rescan_page = rescan_page + 1;
        }
        Ok(discovered)
    }

    fn queue_ci_attempts(
        &self,
        principal: &str,
        sub: &TriggerSubscription,
        cursor: &mut CiCursor,
        discovered: Vec<Value>,
        recorded: &BTreeSet<(i64, i64, i64)>,
    ) -> Result<(), PollCycle> {
        let store = self.engine.store();
        let invalid = || self.ci_vendor_failure(principal, sub, RESPONSE_SHAPE_INVALID.into());
        let store_failed = |error: cortexkit_store::StoreError| PollCycle::StoreFailed {
            reason: error.to_string(),
        };
        let mut unrecorded = Vec::new();
        for run in discovered {
            let Some(meta) = metadata(&run) else {
                return Err(invalid());
            };
            // Original creation time survives reruns. Only a completed attempt's
            // completion time can establish that this watch never needed it.
            if run["status"] == "completed" {
                let Some(completed) = timestamp(&run, "updated_at") else {
                    return Err(invalid());
                };
                if completed < sub.created_at_ms {
                    continue;
                }
            }
            let key = format!("{}:{}", meta.run_id, meta.run_attempt);
            if cursor.open.contains_key(&key)
                || recorded.contains(&(meta.repository_id, meta.run_id, meta.run_attempt))
            {
                continue;
            }
            let event = run_key(&run, &meta).map_err(|_| invalid())?;
            unrecorded.push((key, event, meta.repository_id, run));
        }
        let events = unrecorded.iter().filter_map(|(_, event, ..)| event.clone());
        let known = store
            .existing_canonical_events(events.collect())
            .map_err(store_failed)?;
        for (key, event, repo, run) in unrecorded {
            if event.is_some_and(|event| known.contains(&event)) {
                continue;
            }
            let Some(created) = timestamp(&run, "created_at") else {
                return Err(invalid());
            };
            cursor.open.insert(
                key,
                OpenAttempt {
                    created,
                    repo,
                    checked: 0,
                },
            );
        }
        Ok(())
    }

    fn process_ci_attempts(
        &self,
        principal: &str,
        sub: &TriggerSubscription,
        cursor: &mut CiCursor,
        repo_name: &str,
        cycle: CiCycle<'_>,
    ) -> Result<CiProgress, PollCycle> {
        let CiCycle {
            base,
            floor,
            now,
            used: used_counter,
            gaps,
            ..
        } = cycle;
        let mut used = *used_counter;
        let invalid = || self.ci_vendor_failure(principal, sub, RESPONSE_SHAPE_INVALID.into());
        let mut order = Vec::with_capacity(cursor.open.len());
        for (key, attempt) in &cursor.open {
            order.push((key.clone(), attempt.checked, attempt.created));
        }
        order.sort_by(|(ak, checked_a, created_a), (bk, checked_b, created_b)| {
            (checked_a, created_a, ak).cmp(&(checked_b, created_b, bk))
        });
        let mut events = Vec::new();
        // Count completed runs/jobs, plus one run for each attempt that finished
        // before this watch was created; such attempts' jobs are never read.
        // Those attempts, and completed items older than event retention, are
        // dropped as `OlderThanWatermark`: the drop-ledger reason for an item
        // below the oldest time this watch may report. Discovery rows and
        // unfinished objects only track later work; they are not delivery items.
        let mut examined = 0usize;
        let mut dropped: Vec<(String, DropReason)> = Vec::new();
        let (mut vanished, mut expired) = (0, 0);
        for (position, (key, _, created)) in order.into_iter().enumerate() {
            if created < floor {
                cursor.open.remove(&key);
                expired += 1;
                gaps.push(PollGapInput {
                    from_ms: created,
                    to_ms: floor,
                    reason: "ci_runs_attempt_expired",
                });
                continue;
            }
            // A run read without its first jobs page cannot progress an attempt.
            // Untouched attempts keep their rank; partially read skips rotate.
            if REQUEST_CAP - used < 2 {
                continue;
            }
            let Some((run_id, run_attempt)) = attempt_ids(&key) else {
                return Err(invalid());
            };
            let mut args = base.clone();
            args["run_id"] = json!(run_id);
            args["attempt_number"] = json!(run_attempt);
            let run = match self.ci_read(
                principal,
                sub,
                RUN_READ,
                &cursor.pinned[RUN_READ],
                args.clone(),
                &mut used,
                true,
            ) {
                Ok(body) => body,
                Err(ReadFailure::Vanished) => {
                    cursor.open.remove(&key);
                    vanished += 1;
                    continue;
                }
                Err(ReadFailure::Cycle(cycle)) if unanswered(&cycle) => {
                    cursor.put_behind(&key, now, position);
                    continue;
                }
                Err(ReadFailure::Cycle(cycle)) => return Err(cycle),
            };
            // The per-attempt endpoint must not silently serve a newer rerun.
            let Some(meta) = metadata(&run).filter(|meta| {
                meta.run_id == run_id
                    && meta.run_attempt == run_attempt
                    && meta.repository_id == cursor.open[&key].repo
            }) else {
                return Err(invalid());
            };
            // Jobs carry the run's actor, event, fork status and creation time
            // in their v2 envelope. Take them from this run read; no extra request.
            let run_attribution = crate::event_envelope::CiRunAttribution::from_run(&run);
            let attempt_started_at = timestamp(&run, "run_started_at");
            // A replacement watch must keep following attempts still in flight
            // when it was created. Only completed attempts can be historical;
            // use the same updated_at completion time as the run envelope.
            if run["status"] == "completed" {
                let Some(completed) = timestamp(&run, "updated_at") else {
                    return Err(invalid());
                };
                if completed < sub.created_at_ms {
                    examined += 1;
                    dropped.push((
                        PolledCi::Run.id(run_id, run_attempt),
                        DropReason::OlderThanWatermark,
                    ));
                    cursor.open.remove(&key);
                    continue;
                }
            }
            args["page"] = json!(1);
            let first = match self.ci_read(
                principal,
                sub,
                JOBS_READ,
                &cursor.pinned[JOBS_READ],
                args.clone(),
                &mut used,
                true,
            ) {
                Ok(body) => body,
                Err(ReadFailure::Vanished) => {
                    cursor.open.remove(&key);
                    vanished += 1;
                    continue;
                }
                Err(ReadFailure::Cycle(cycle)) if unanswered(&cycle) => {
                    cursor.put_behind(&key, now, position);
                    continue;
                }
                Err(ReadFailure::Cycle(cycle)) => return Err(cycle),
            };
            let Some((count, mut jobs)) = page(first, "jobs") else {
                return Err(invalid());
            };
            let pages = count.div_ceil(CI_PAGE_SIZE).max(1);
            let oversized = count > 500;
            if !oversized && pages - 1 > (REQUEST_CAP - used) as u64 {
                let attempt = cursor.open.get_mut(&key).expect("open attempt");
                if !attempt.jobs_missing() {
                    attempt.checked = now;
                }
                continue;
            }
            if !oversized {
                let (mut gone, mut unread) = (false, false);
                for number in 2..=pages {
                    args["page"] = json!(number);
                    let body = match self.ci_read(
                        principal,
                        sub,
                        JOBS_READ,
                        &cursor.pinned[JOBS_READ],
                        args.clone(),
                        &mut used,
                        true,
                    ) {
                        Ok(body) => body,
                        Err(ReadFailure::Vanished) => {
                            gone = true;
                            break;
                        }
                        Err(ReadFailure::Cycle(cycle)) if unanswered(&cycle) => {
                            unread = true;
                            break;
                        }
                        Err(ReadFailure::Cycle(cycle)) => return Err(cycle),
                    };
                    let Some((page_count, next)) = page(body, "jobs") else {
                        return Err(invalid());
                    };
                    if page_count != count {
                        return Err(invalid());
                    }
                    jobs.extend(next);
                }
                if gone {
                    cursor.open.remove(&key);
                    vanished += 1;
                    continue;
                }
                if unread {
                    cursor.put_behind(&key, now, position);
                    continue;
                }
                if jobs.len() as u64 != count {
                    return Err(invalid());
                }
                for job in jobs {
                    let Some(conclusion) = completed_conclusion(&job) else {
                        continue;
                    };
                    examined += 1;
                    // Its condition wasn't met, so it never ran. There can be
                    // more of these than of all other jobs together.
                    if ci_job_event(conclusion).is_none() {
                        dropped.push((
                            PolledCi::Job.id(&job["id"], run_attempt),
                            DropReason::SkippedJob,
                        ));
                        continue;
                    }
                    // GitHub copies successful jobs into reruns without running
                    // them again, so it sends no workflow_job webhook for them.
                    if run_attempt > 1
                        && timestamp(&job, "started_at")
                            .or_else(|| timestamp(&job, "completed_at"))
                            .zip(attempt_started_at)
                            .is_some_and(|(job_started, attempt_started)| {
                                job_started < attempt_started
                            })
                    {
                        dropped.push((
                            PolledCi::Job.id(&job["id"], run_attempt),
                            DropReason::CarriedOverJob,
                        ));
                        continue;
                    }
                    match ci_event(
                        job,
                        &meta,
                        Some(&run_attribution),
                        false,
                        floor,
                        repo_name,
                        sub,
                    ) {
                        Ok(CiItem::Event(event)) => events.push(*event),
                        Ok(CiItem::BelowAgeFloor(id)) => {
                            dropped.push((id, DropReason::OlderThanWatermark))
                        }
                        Err(()) => return Err(invalid()),
                    }
                }
            }
            if completed_conclusion(&run).is_some() {
                if oversized {
                    let Some(updated) = timestamp(&run, "updated_at") else {
                        return Err(invalid());
                    };
                    gaps.push(PollGapInput {
                        from_ms: created,
                        to_ms: updated,
                        reason: "ci_attempt_too_large",
                    });
                }
                examined += 1;
                match ci_event(run, &meta, None, true, floor, repo_name, sub) {
                    Ok(CiItem::Event(event)) => events.push(*event),
                    Ok(CiItem::BelowAgeFloor(id)) => {
                        dropped.push((id, DropReason::OlderThanWatermark))
                    }
                    Err(()) => return Err(invalid()),
                }
                cursor.open.remove(&key);
            } else {
                cursor.put_behind(&key, now, position);
            }
        }
        *used_counter = used;
        Ok(CiProgress {
            events,
            examined,
            dropped,
            vanished,
            expired,
        })
    }

    fn commit_ci_progress(
        &self,
        principal: &str,
        sub: &TriggerSubscription,
        cursor: CiCursor,
        progress: CiProgress,
        cycle: CiCycle<'_>,
    ) -> PollCycle {
        let CiCycle { now, gaps, .. } = cycle;
        let CiProgress {
            events,
            examined,
            dropped,
            vanished,
            expired,
        } = progress;
        let store = self.engine.store();
        let cursor = serde_json::to_value(cursor).expect("serializable CI cursor");
        let inputs = events
            .iter()
            .map(|event| KeyedPollEventInput {
                event: PollEventInput {
                    vendor_event_id: &event.vendor_id,
                    payload: &event.payload,
                    observed_at_ms: now,
                    item_kind: Some(event.item_kind),
                    activity_at_ms: Some(event.activity_at_ms),
                    actor: &ActorAttribution::NotEnriched,
                },
                identity: Some(KeyedEventIdentity {
                    event_key: &event.key,
                    event_name: event.event_name,
                    repo_id: event.repo_id,
                    change: None,
                    headers: &event.headers,
                }),
                delivery_id: None,
                envelope_context: crate::event_envelope::EnvelopeContext {
                    ci_run: event.ci_run.clone(),
                    ..Default::default()
                },
            })
            .collect::<Vec<_>>();
        let mut relay_activity = Vec::new();
        if let Some(stopped) = super::stopped_before_commit() {
            return stopped;
        }
        match store.commit_keyed_poll_success_observing_relay(
            principal,
            &sub.connection_id,
            &sub.subscription_id,
            &cursor,
            &inputs,
            now,
            gaps,
            self.relay_health.as_ref().map(|_| &mut relay_activity),
        ) {
            Ok(outcomes) => {
                self.note_relay_poll_inserts(&relay_activity, now);
                RUNS_VANISHED.fetch_add(vanished, Ordering::Relaxed);
                RUNS_EXPIRED.fetch_add(expired, Ordering::Relaxed);
                accounting::record_ledger(
                    &sub.subscription_id,
                    examined,
                    events.iter().map(|event| event.vendor_id.as_str()),
                    dropped,
                    &outcomes,
                );
                let inserted = outcomes
                    .iter()
                    .filter(|o| matches!(o, TriggerEventInsertOutcome::Inserted { .. }))
                    .count();
                PollCycle::Completed {
                    inserted,
                    duplicates: outcomes.len() - inserted,
                }
            }
            Err(crate::storage::PollCommitError::Inactive) => PollCycle::NotEligible {
                reason: SUBSCRIPTION_NOT_ACTIVE.into(),
            },
            Err(error) => PollCycle::StoreFailed {
                reason: error.to_string(),
            },
        }
    }

    pub(super) fn poll_ci_runs(&self, principal: &str, sub: &TriggerSubscription) -> PollCycle {
        self.poll_ci_runs_at(principal, sub, now_ms())
    }

    // An explicit start time makes restart/outage/budget tests deterministic,
    // without replacing the real authorization, dispatch or fenced commit path.
    fn poll_ci_runs_at(&self, principal: &str, sub: &TriggerSubscription, now: i64) -> PollCycle {
        if self.waiting_for_ci_quota(&sub.subscription_id, now) {
            return PollCycle::Deferred {
                reason: "github_actions_quota".into(),
            };
        }
        let sub = match self.not_ahead(sub, now) {
            Ok(sub) => sub,
            Err(cycle) => return cycle,
        };
        let sub = &*sub;
        let store = self.engine.store();
        let store_failed = |error: cortexkit_store::StoreError| PollCycle::StoreFailed {
            reason: error.to_string(),
        };
        // Validate the subscription's cursor and fixed arguments, and look up
        // required action schemas before reserving requests. All CI subscriptions
        // share a request limit over the preceding hour, and reservations never
        // receive refunds. A subscription that cannot poll must not consume
        // the allowance other subscriptions need.
        let mut cursor: CiCursor = match CiCursor::deserialize(&sub.cursor_state) {
            Ok(cursor) => cursor,
            Err(_) => {
                return self.suspend(principal, &sub.subscription_id, "cursor_state_unusable")
            }
        };
        if cursor.open.keys().any(|key| attempt_ids(key).is_none()) {
            return self.suspend(principal, &sub.subscription_id, "cursor_state_unusable");
        }
        let Some(fixed) = sub.fixed_args.as_object() else {
            return self.suspend(principal, &sub.subscription_id, "fixed_args_unusable");
        };
        let Some((owner, repo)) = fixed
            .get("owner")
            .and_then(Value::as_str)
            .zip(fixed.get("repo").and_then(Value::as_str))
        else {
            return self.suspend(principal, &sub.subscription_id, "fixed_args_unusable");
        };
        for action in [RUN_READ, JOBS_READ] {
            if !cursor.pinned.contains_key(action) {
                match store.catalog_action(principal, &sub.connection_id, action) {
                    Ok(Some(action_row)) => {
                        cursor.pinned.insert(action.into(), action_row.schema_hash);
                    }
                    Ok(None) => {
                        return self.suspend(principal, &sub.subscription_id, "action_not_found")
                    }
                    Err(error) => return store_failed(error),
                }
            }
        }
        #[cfg(test)]
        CI_QUOTA_ADMISSION_CALLS.with(|calls| calls.set(calls.get() + 1));
        match store.reserve_github_actions_quota(
            principal,
            &sub.subscription_id,
            QuotaRequest::CiCycle,
            now,
        ) {
            Ok(QuotaAdmission::Reserved { .. }) => {}
            Ok(QuotaAdmission::Inactive) => {
                return PollCycle::NotEligible {
                    reason: SUBSCRIPTION_NOT_ACTIVE.into(),
                }
            }
            Ok(QuotaAdmission::Deferred { retry_at_ms }) => {
                let mut waits = self
                    .ci_quota_waits
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner());
                waits.retain(|_, until| *until > now);
                if waits.len() >= 4096 && !waits.contains_key(&sub.subscription_id) {
                    if let Some(oldest) = waits
                        .iter()
                        .min_by_key(|(_, until)| **until)
                        .map(|(id, _)| id.clone())
                    {
                        waits.remove(&oldest);
                    }
                }
                waits.insert(sub.subscription_id.clone(), retry_at_ms);
                CI_POLLS_DEFERRED.fetch_add(1, Ordering::Relaxed);
                return PollCycle::Deferred {
                    reason: "github_actions_quota".into(),
                };
            }
            Err(error) => return store_failed(error),
        }
        match store.record_poll_attempt(principal, &sub.subscription_id, now) {
            Ok(true) => {}
            Ok(false) => {
                return PollCycle::NotEligible {
                    reason: SUBSCRIPTION_NOT_ACTIVE.into(),
                }
            }
            Err(error) => return store_failed(error),
        }
        let repo_name = format!("{owner}/{repo}").to_lowercase();
        // A webhook records completion independently of this cursor. Reconcile
        // before spending vendor reads or reporting an expiry gap for a run we
        // actually recorded. Keep the matches through discovery in case GitHub
        // still lists one of those attempts as in progress.
        let unfinished = cursor.open.values().filter(|entry| !entry.jobs_missing());
        let recorded = if let Some(oldest) = unfinished.map(|entry| entry.created).min() {
            match store.recorded_ci_attempts(&repo_name, oldest) {
                Ok(recorded) => recorded,
                Err(error) => return store_failed(error),
            }
        } else {
            BTreeSet::new()
        };
        cursor.open.retain(|key, entry| {
            let (run, attempt) = attempt_ids(key).expect("validated cursor attempt key");
            entry.jobs_missing() || !recorded.contains(&(entry.repo, run, attempt))
        });
        let base = json!({"owner":owner, "repo":repo});
        let floor = now.saturating_sub(AGE_FLOOR_MS);
        // A watch that never got through a poll has scanned nothing. Webhooks
        // may have brought failed runs since it was made, and those count.
        let explained = cursor
            .scanned_through_ms
            .unwrap_or(floor.max(sub.created_at_ms));
        let scanned = cursor.scanned_through_ms.unwrap_or(now);
        // The run and its failed job come in separate webhooks, and the second
        // can get lost. The time scanned so far is saved with the events, so an
        // attempt is picked once, and one without any job is not read again.
        let failures =
            match store.unexplained_ci_failures(&repo_name, MISSING_JOB_DELAY_MS, explained, now) {
                Ok(failures) => failures,
                Err(error) => return store_failed(error),
            };
        let from = scanned.saturating_sub(sub.cadence_s.saturating_mul(2_000));
        for failure in failures {
            // Older jobs wouldn't be reported.
            if failure.ended_at_ms >= floor.max(sub.created_at_ms) {
                cursor.open.insert(
                    format!("{}:{}", failure.run_id, failure.run_attempt),
                    OpenAttempt {
                        // A rerun keeps the time at which its first attempt was
                        // created, which can be too long ago by now.
                        created: failure.ended_at_ms,
                        repo: failure.repo_id,
                        checked: JOBS_MISSING,
                    },
                );
            }
        }
        let mut gaps = Vec::new();
        if scanned < floor {
            gaps.push(PollGapInput {
                from_ms: scanned,
                to_ms: floor,
                reason: "ci_runs_outage",
            });
        }
        let mut used = 0;
        let discovered = match self.discover_ci_runs(
            principal,
            sub,
            &mut cursor,
            CiCycle {
                base: &base,
                from,
                floor,
                now,
                used: &mut used,
                gaps: &mut gaps,
            },
        ) {
            Ok(discovered) => discovered,
            Err(cycle) => return cycle,
        };
        if let Err(cycle) =
            self.queue_ci_attempts(principal, sub, &mut cursor, discovered, &recorded)
        {
            return cycle;
        }
        for created in bound_open_attempts(&mut cursor) {
            gaps.push(PollGapInput {
                from_ms: created,
                to_ms: now,
                reason: "ci_runs_open_limit",
            });
        }
        let progress = match self.process_ci_attempts(
            principal,
            sub,
            &mut cursor,
            &repo_name,
            CiCycle {
                base: &base,
                from,
                floor,
                now,
                used: &mut used,
                gaps: &mut gaps,
            },
        ) {
            Ok(progress) => progress,
            Err(cycle) => return cycle,
        };
        cursor.scanned_through_ms = Some(now);
        self.commit_ci_progress(
            principal,
            sub,
            cursor,
            progress,
            CiCycle {
                base: &base,
                from,
                floor,
                now,
                used: &mut used,
                gaps: &mut gaps,
            },
        )
    }
}

/// Classify one completed run or job as an event or an item too old to deliver.
enum CiItem {
    Event(Box<CiEvent>),
    /// Reject an item whose activity timestamp precedes the oldest allowed
    /// time, and retain the vendor identity its event would have used.
    BelowAgeFloor(String),
}

fn ci_event(
    mut body: Value,
    meta: &RunMetadata,
    run_attribution: Option<&crate::event_envelope::CiRunAttribution>,
    is_run: bool,
    floor: i64,
    repo: &str,
    sub: &TriggerSubscription,
) -> Result<CiItem, ()> {
    let conclusion = completed_conclusion(&body).ok_or(())?.to_owned();
    let activity_at_ms =
        timestamp(&body, if is_run { "updated_at" } else { "completed_at" }).ok_or(())?;
    let kind = if is_run { PolledCi::Run } else { PolledCi::Job };
    if activity_at_ms < floor {
        tracing::warn!(
            target: "poller",
            run = %meta.run_id,
            run_attempt = %meta.run_attempt,
            kind = if is_run { "ci_run" } else { "ci_job" },
            item = %body["id"],
            "ci_age_floor_refused"
        );
        return Ok(CiItem::BelowAgeFloor(
            kind.id(&body["id"], meta.run_attempt),
        ));
    }
    let id = body
        .get("id")
        .and_then(Value::as_i64)
        .filter(|id| *id > 0)
        .ok_or(())?;
    let event_name = if is_run {
        RUN_EVENT
    } else {
        ci_job_event(&conclusion).ok_or(())?
    };
    let key = crate::event_key::derive_event_key(
        event_name,
        &json!({"repo_id":meta.repository_id,
        "run_id":meta.run_id, "job_id":id, "run_attempt":meta.run_attempt, "conclusion":conclusion}),
    )
    .map_err(|_| ())?;
    if !is_run {
        body["run"] = serde_json::to_value(meta).map_err(|_| ())?;
    }
    Ok(CiItem::Event(Box::new(CiEvent {
        vendor_id: kind.id(id, meta.run_attempt),
        payload: body,
        activity_at_ms,
        item_kind: if is_run { "ci_run" } else { "ci_job" },
        event_name,
        key,
        repo_id: meta.repository_id,
        ci_run: run_attribution.cloned(),
        headers: EventHeaders {
            repo: repo.into(),
            project: sub.project_id.clone(),
            other_projects: sub.other_projects.clone(),
            branch: meta.head_branch.clone(),
            conclusion: Some(conclusion),
            pr: (meta.pull_requests.len() == 1)
                .then(|| {
                    meta.pull_requests[0]
                        .get("number")
                        .and_then(Value::as_i64)
                        .map(|number| number.to_string())
                })
                .flatten(),
        },
    })))
}

#[cfg(test)]
mod tests {
    mod missing_job_tests;

    #[test]
    fn pending_attempt_limit_records_eviction_as_a_durable_gap() {
        let f = Fixture::new();
        let runs = (1..=4097)
            .map(|id| run(id, 1, f.now - id * 1000, "in_progress", None))
            .collect::<Vec<_>>();
        for run in &runs {
            f.add(run.clone(), Vec::new(), false);
        }
        f.open(&runs);
        f.poll_checked(0);
        assert!(f.cursor()["open"].as_object().unwrap().len() <= 4096);
        assert!(
            f.cursor()["open"].get("4097:1").is_none(),
            "oldest attempt must be evicted first"
        );
        assert!(
            f.gaps()
                .iter()
                .any(|gap| gap["reason"] == "ci_runs_open_limit"),
            "eviction coverage must be durable"
        );
    }
    use super::*;
    use crate::credentials::{
        CredentialError, ResolvedCredential, StubCredentialSource, TransientCredentialError,
    };
    use crate::storage::{CatalogActionInput, Ceiling, GrantInput, PlexusStore};
    use crate::test_scratch::Scratch;
    use crate::transport::{TransportRequest, TransportResponse};
    use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};

    const PRINCIPAL: &str = "ci-owner";
    const CONNECTION: &str = "conn-github-actions";
    const HANDLE: &[u8] = b"test:ci-handle";

    #[test]
    fn webhook_completion_clears_an_open_attempt_without_a_vendor_recheck() {
        use crate::storage::relay::{CommitOutcome, Event, Hello};

        let f = Fixture::new();
        let pending = run(1, 1, f.now, "in_progress", None);
        f.add(pending.clone(), vec![], true);
        assert_eq!(f.poll_checked(0), 0);
        assert!(f.cursor()["open"].get("1:1").is_some());

        f.store
            .relay_hello(
                "github",
                &Hello {
                    v: 1,
                    source: "github".into(),
                    stream_id: "ci-stream".into(),
                    next_seq: 1,
                    oldest_seq: 1,
                    last_acked_seq: 0,
                },
            )
            .unwrap();
        let result = f.store.commit_relay_event_with_outcome("github", "ci-stream", &Event {
            seq: 1, delivery_id: "ci-completed".into(), event: "workflow_run".into(),
            action: Some("completed".into()), installation_id: 42,
            received_at: iso8601::format_millis(f.now + 60_000), stub: None,
            body: json!({
                "repository": {"id": 101, "full_name": "owner/repo"},
                "workflow_run": run(1, 1, f.now, "completed", Some("future_vendor_conclusion")),
            }),
        }).unwrap();
        assert_eq!(result, CommitOutcome::Stored);

        // Discovery still sees the in-progress attempt. Only the durable
        // webhook proves it finished; the new attempt for the same run stays open.
        f.add(run(1, 2, f.now, "in_progress", None), vec![], true);
        let before = f.requests().len();
        assert_eq!(f.poll_checked(1), 0);
        let cursor = f.cursor();
        assert!(
            cursor["open"].get("1:1").is_none(),
            "recorded completion must leave open"
        );
        assert!(cursor["open"].get("1:2").is_some());
        assert_eq!(
            f.requests().len() - before,
            4,
            "only the new attempt gets vendor reads"
        );
        assert_eq!(f.events().len(), 1);
        assert!(f.gaps().is_empty());
    }

    #[test]
    fn unchecked_legacy_attempts_get_a_read_or_a_durable_expiry_gap() {
        let f = Fixture::new();
        let expired_at = f.now - AGE_FLOOR_MS - 1;
        let expired = run(1, 1, expired_at, "in_progress", None);
        let waiting = run(2, 1, f.now, "in_progress", None);
        f.open(&[expired, waiting.clone()]);
        let mut cursor = f.cursor();
        for entry in cursor["open"].as_object_mut().unwrap().values_mut() {
            entry["last_checked_ms"] = json!(0);
        }
        f.set_cursor(cursor);
        f.add(waiting, vec![], false);

        assert_eq!(f.poll_checked(0), 0);
        assert_eq!(f.requests().len(), 4);
        assert_eq!(f.requests()[2].args["run_id"], 2);
        assert_eq!(
            f.cursor()["open"],
            json!({
                "2:1": {"created": f.now, "repo": 101, "checked": f.now + 2},
            })
        );
        assert_eq!(
            f.gaps(),
            vec![json!({"reason": "ci_runs_attempt_expired",
            "from_ms": expired_at, "to_ms": expired_at + 1})]
        );
    }

    #[test]
    fn ci_polling_and_flow_read_bursts_share_the_hourly_ledger() {
        let f = Fixture::new();
        for _ in 0..591 {
            assert!(matches!(
                f.engine
                    .store()
                    .reserve_github_actions_flow_read_quota(f.now)
                    .unwrap(),
                QuotaAdmission::Reserved { .. }
            ));
        }
        let poller = TestPoller::new(f.engine.clone());
        assert!(matches!(
            poller.poll_ci_runs_at(PRINCIPAL, &f.watch(), f.now),
            PollCycle::Completed { .. }
        ));
        let used: i64 = f
            .conn()
            .query_row("SELECT SUM(requests) FROM github_actions_quota", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(
            used, 599,
            "591 flow requests plus the unchanged eight-request cycle"
        );
        assert!(matches!(
            f.engine
                .store()
                .reserve_github_actions_flow_read_quota(f.now)
                .unwrap(),
            QuotaAdmission::Reserved { .. }
        ));
        assert!(matches!(
            f.engine
                .store()
                .reserve_github_actions_flow_read_quota(f.now)
                .unwrap(),
            QuotaAdmission::Deferred { .. }
        ));
        let before = f.requests().len();
        assert!(matches!(
            poller.poll_ci_runs_at(PRINCIPAL, &f.watch(), f.now + 300_000),
            PollCycle::Deferred { .. }
        ));
        assert_eq!(
            f.requests().len(),
            before,
            "polling defers without sending when flow reads filled its window"
        );
        assert_eq!(
            f.conn()
                .query_row("SELECT SUM(requests) FROM github_actions_quota", [], |r| {
                    r.get::<_, i64>(0)
                })
                .unwrap(),
            600
        );
    }

    #[test]
    fn deferred_ci_waits_without_admission_until_the_exact_deadline() {
        let f = Fixture::new();
        for id in 0..75 {
            f.sql(&format!(
                "INSERT INTO github_actions_quota VALUES ('full-{id}', {}, 8)",
                f.now
            ));
        }
        let watch = f.watch();
        let poller = TestPoller::new(f.engine.clone());
        let retry_at = f.now + 3_600_001;
        CI_QUOTA_ADMISSION_CALLS.with(|calls| calls.set(0));
        assert!(matches!(
            poller.poll_ci_runs_at(PRINCIPAL, &watch, f.now),
            PollCycle::Deferred { .. }
        ));
        assert_eq!(
            poller
                .ci_quota_waits
                .lock()
                .unwrap()
                .get(&watch.subscription_id),
            Some(&retry_at)
        );
        assert_eq!(CI_QUOTA_ADMISSION_CALLS.with(Cell::get), 1);
        let quota_rows = || {
            f.conn()
                .query_row(
                    "SELECT COUNT(*), COALESCE(SUM(requests), 0) FROM github_actions_quota",
                    [],
                    |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
                )
                .unwrap()
        };
        assert_eq!(quota_rows(), (75, 600));
        for before_deadline in [f.now + 1, f.now + 1000, f.now + 1_000_000, retry_at - 1] {
            assert!(matches!(
                poller.poll_ci_runs_at(PRINCIPAL, &watch, before_deadline),
                PollCycle::Deferred { .. }
            ));
            assert_eq!(
                CI_QUOTA_ADMISSION_CALLS.with(Cell::get),
                1,
                "cached CI quota wait must skip admission before its deadline"
            );
            assert_eq!(
                quota_rows(),
                (75, 600),
                "deferred ticks must not reserve or prune quota rows"
            );
            assert!(f.requests().is_empty());
            assert_eq!(f.watch().last_polled_at_ms, None);
        }
        assert!(matches!(
            poller.poll_ci_runs_at(PRINCIPAL, &watch, retry_at),
            PollCycle::Completed { .. }
        ));
        assert_eq!(CI_QUOTA_ADMISSION_CALLS.with(Cell::get), 2);
        assert_eq!(
            quota_rows(),
            (1, 8),
            "the first admissible tick must reserve a complete cycle"
        );
        assert_eq!(f.requests().len(), 2);
    }

    #[test]
    fn scheduler_skips_ci_quota_waits_until_the_deadline() {
        let f = Fixture::new();
        for id in 0..75 {
            f.sql(&format!(
                "INSERT INTO github_actions_quota VALUES ('full-{id}', {}, 8)",
                f.now
            ));
        }
        let scheduler = crate::scheduler::Scheduler::new(f.engine.clone(), 86_400_000);
        let principals = vec![PRINCIPAL.to_owned()];
        let retry_at = f.now + 3_600_001;
        CI_QUOTA_ADMISSION_CALLS.with(|calls| calls.set(0));
        let first = scheduler.run_pass_report(&principals, f.now);
        assert_eq!(first.outcomes.len(), 1);
        assert!(matches!(
            first.outcomes[0].cycle,
            PollCycle::Deferred { .. }
        ));
        assert_eq!(CI_QUOTA_ADMISSION_CALLS.with(Cell::get), 1);
        for before_deadline in [f.now + 1, f.now + 1000, f.now + 1_000_000, retry_at - 1] {
            assert_eq!(
                f.store
                    .due_subscriptions(PRINCIPAL, before_deadline)
                    .unwrap()
                    .len(),
                1,
                "the active CI watch remains cadence-due while waiting for quota"
            );
            assert!(
                scheduler
                    .run_pass_report(&principals, before_deadline)
                    .outcomes
                    .is_empty(),
                "quota-waiting CI watch must not be polled"
            );
            assert!(
                scheduler.due_now(&principals, before_deadline).is_empty(),
                "quota-waiting CI watch must be excluded from due selection"
            );
            assert_eq!(CI_QUOTA_ADMISSION_CALLS.with(Cell::get), 1);
            assert!(f.requests().is_empty());
        }
        // At the deadline the scheduler selects the watch again. Selection is
        // judged at the pass time this test passes in (`retry_at`). The test
        // stops at selection: running the pass would call `poll_once`, which
        // checks the quota wait against the real wall clock, and this
        // deterministic test does not move the real clock to the deadline.
        assert_eq!(scheduler.due_now(&principals, retry_at).len(), 1);
        assert_eq!(CI_QUOTA_ADMISSION_CALLS.with(Cell::get), 1);
    }

    #[test]
    fn ci_page_size_matches_the_catalog_transport_constants() {
        let source =
            subc_jsonc::jsonc_to_json(include_str!("../../../../catalog/github_actions.jsonc"))
                .expect("shipped catalog is valid JSONC");
        let manifest: Value = serde_json::from_str(&source).unwrap();
        for name in ["list_workflow_runs", JOBS_READ] {
            let action = manifest["actions_baseline"]
                .as_array()
                .unwrap()
                .iter()
                .find(|action| action["name"] == name)
                .unwrap();
            assert_eq!(
                action["http"]["request_constants"]["per_page"], CI_PAGE_SIZE,
                "CI page arithmetic must match the vendor transport"
            );
        }
    }

    #[test]
    #[ignore = "audit quota admission measurement, not a timing gate"]
    fn audit_full_quota_failed_admissions_per_hour() {
        let f = Fixture::new();
        for id in 0..75 {
            f.sql(&format!(
                "INSERT INTO github_actions_quota VALUES ('full-{id}', {}, 8)",
                f.now
            ));
        }
        let watch = f.watch();
        let before = CI_POLLS_DEFERRED.load(Ordering::Relaxed);
        let started = std::time::Instant::now();
        for second in 0..3600 {
            assert!(matches!(
                TestPoller::new(f.engine.clone()).poll_ci_runs_at(
                    PRINCIPAL,
                    &watch,
                    f.now + second * 1000
                ),
                PollCycle::Deferred { .. }
            ));
        }
        println!(
            "full-quota hour without retained deadline: {} failed admissions, {}ms",
            CI_POLLS_DEFERRED.load(Ordering::Relaxed) - before,
            started.elapsed().as_millis()
        );
        let poller = TestPoller::new(f.engine.clone());
        let before = CI_POLLS_DEFERRED.load(Ordering::Relaxed);
        let started = std::time::Instant::now();
        for second in 0..3600 {
            assert!(matches!(
                poller.poll_ci_runs_at(PRINCIPAL, &watch, f.now + second * 1000),
                PollCycle::Deferred { .. }
            ));
        }
        let failed = CI_POLLS_DEFERRED.load(Ordering::Relaxed) - before;
        println!(
            "full-quota hour with retained deadline: {failed} failed admissions, {}ms",
            started.elapsed().as_millis()
        );
        assert_eq!(failed, 1);
        assert!(matches!(
            poller.poll_ci_runs_at(PRINCIPAL, &watch, f.now + 3_600_001),
            PollCycle::Completed { .. }
        ));
    }

    #[test]
    #[ignore = "audit performance measurement, not a timing gate"]
    fn audit_polling_cost_measurement() {
        let f = Fixture::new();
        let waiting = run(1, 1, f.now, "waiting", None);
        f.open(std::slice::from_ref(&waiting));
        f.add(waiting, jobs(500, f.now), false);
        let started = std::time::Instant::now();
        f.poll_checked(0);
        // A measurement must have measured something: the attempt was polled.
        assert!(
            !f.requests().is_empty(),
            "the 500-job attempt was not polled"
        );
        println!(
            "waiting 500-job attempt: {} requests, {}ms, {} delivered jobs",
            f.requests().len(),
            started.elapsed().as_millis(),
            f.events().len()
        );
        let started = std::time::Instant::now();
        for id in 1..=200 {
            f.store
                .canonical_event_by_key(&format!("missing-{id}"))
                .unwrap();
        }
        println!(
            "200 canonical lookup round trips: {}us",
            started.elapsed().as_micros()
        );
        let started = std::time::Instant::now();
        let _ = page(json!({"total_count":500,"jobs":jobs(500, f.now)}), "jobs").unwrap();
        println!(
            "owned 500-job page extraction including body construction: {}us",
            started.elapsed().as_micros()
        );
        let mut attempts = (0..1000)
            .map(|id| {
                (
                    id,
                    OpenAttempt {
                        created: f.now - id * 1000,
                        repo: 101,
                        checked: id % 7,
                    },
                )
            })
            .collect::<Vec<_>>();
        let started = std::time::Instant::now();
        attempts.sort_by_key(|(key, entry)| (entry.checked, entry.created, *key));
        println!(
            "1000 open-attempt comparator sort: {}us",
            started.elapsed().as_micros(),
        );
    }

    #[test]
    fn older_rerun_is_found_within_a_rotation_and_large_attempt_fits() {
        let f = Fixture::new();
        for id in 1..=200 {
            f.add(
                run(id, 1, f.now - 86_400_000, "waiting", None),
                vec![],
                true,
            );
        }
        f.add(
            run(201, 2, f.now - 86_400_001, "completed", Some("success")),
            jobs(500, f.now),
            true,
        );
        // Each poll reads one page of recently created runs (the cadence
        // lookback), one page of a rescan that rotates through the last week
        // of runs a page per poll, and then checks open attempts, up to eight
        // requests in all. The rerun (run 201) is older than the lookback, so
        // only the rescan finds it, on its third page. Once found, its older
        // creation time ranks it ahead of the waiting runs not yet checked.
        // Finishing it takes six reads, one for the run and five 100-job
        // pages, which is exactly what the two discovery reads leave.
        for tick in 0..3 {
            let mut cursor = f.cursor();
            cursor["scanned_through_ms"] = json!(f.now + tick * 300_000);
            f.set_cursor(cursor);
            f.poll_checked(tick);
        }
        assert!(
            f.events()
                .iter()
                .any(|(_, payload, _)| payload["id"] == 201),
            "older rerun discovered within one rotation"
        );
        assert_eq!(
            f.events()
                .iter()
                .filter(|(kind, _, _)| kind == "ci_job")
                .count(),
            500,
            "large attempt finishes while rotation is active"
        );
    }

    #[test]
    fn expired_attempt_persists_a_coverage_gap() {
        let f = Fixture::new();
        let created = f.now - AGE_FLOOR_MS - 1;
        f.open(&[run(1, 1, created, "waiting", None)]);
        f.poll_checked(0);
        assert!(
            f.gaps()
                .iter()
                .any(|gap| gap["reason"] == "ci_runs_attempt_expired"
                    && gap["from_ms"] == created
                    && gap["to_ms"] == f.now - AGE_FLOOR_MS),
            "expired attempt coverage gap must be durable"
        );
    }

    #[test]
    fn extreme_cadence_does_not_overflow_discovery() {
        let f = Fixture::new();
        let mut sub = f.watch();
        sub.cadence_s = i64::MAX;
        assert!(matches!(
            TestPoller::new(f.engine.clone()).poll_ci_runs_at(PRINCIPAL, &sub, f.now),
            PollCycle::Completed { .. }
        ));
    }

    #[test]
    fn actor_reads_do_not_retry_throttling_but_retry_server_errors() {
        for (code, expected) in [("http_429", 1), ("http_503", 2)] {
            let f = Fixture::new();
            f.store
                .reserve_github_actions_quota(
                    PRINCIPAL,
                    &f.watch.subscription_id,
                    QuotaRequest::CiCycle,
                    f.now,
                )
                .unwrap();
            f.fail(RUN_READ, 1, 1, 1, code);
            let poller = TestPoller::new(f.engine.clone());
            let budget = CallBudget::new(32);
            let source = ActorSource {
                connection_id: CONNECTION.into(),
                action: RUN_READ.into(),
                methods: vec![],
            };
            let first = budget.try_take(1).unwrap().take_one().unwrap();
            assert!(poller
                .dispatch_actor_read_with_retry(
                    PRINCIPAL,
                    &f.watch(),
                    &source,
                    "pin-get_workflow_run",
                    json!({"owner":"OWNER","repo":"Repo","run_id":1,"attempt_number":1}),
                    ActorRetryAttempt {
                        first,
                        budget: &budget
                    }
                )
                .is_err());
            assert_eq!(
                f.requests().len(),
                expected,
                "actor retry dispatch count for {code}"
            );
        }
    }

    #[test]
    fn exhausted_actor_budget_skips_remaining_history_queries() {
        let f = Fixture::new();
        let mut sub = f.watch();
        sub.actor_source = Some(ActorSource {
            connection_id: CONNECTION.into(),
            action: RUN_READ.into(),
            methods: vec!["get_comments".into()],
        });
        let events = (0..150)
            .map(|id| DerivedEvent {
                vendor_event_id: format!("issue-{id}"),
                payload: json!({"id":id,"number":id+1}),
                replay_candidate: false,
                activity_at_ms: None,
            })
            .collect::<Vec<_>>();
        PREVIOUS_OBSERVATION_READS.with(|reads| reads.set(0));
        let started = std::time::Instant::now();
        let (actors, _) = TestPoller::new(f.engine.clone()).enrich_actor_logins(
            PRINCIPAL,
            &sub,
            &events,
            Some("issue"),
        );
        let reads = PREVIOUS_OBSERVATION_READS.with(Cell::get);
        println!(
            "150-row enrichment: {reads} history queries, {}us",
            started.elapsed().as_micros()
        );
        assert_eq!(
            reads, 32,
            "exhausted actor budget must not query remaining history"
        );
        assert!(matches!(
            actors.last().unwrap(),
            ActorAttribution::Unknown {
                code: ActorUnknownCode::CallCapExhausted,
                ..
            }
        ));
    }

    #[test]
    fn failure_after_deactivation_is_not_a_vendor_failure() {
        let f = Fixture::new();
        f.store
            .suspend(PRINCIPAL, &f.watch.subscription_id, "test suspension")
            .unwrap();
        assert!(
            matches!(
                TestPoller::new(f.engine.clone()).vendor_failure_cycle(
                    PRINCIPAL,
                    &f.watch.subscription_id,
                    "http_500".into()
                ),
                PollCycle::NotEligible { .. }
            ),
            "inactive failure must not report a recorded vendor failure"
        );
    }

    #[test]
    fn inactive_selected_ci_watch_is_not_a_store_or_vendor_failure() {
        let f = Fixture::new();
        let selected = f.watch();
        f.store
            .suspend(PRINCIPAL, &selected.subscription_id, "test suspension")
            .unwrap();
        assert!(
            matches!(
                TestPoller::new(f.engine.clone()).poll_ci_runs_at(PRINCIPAL, &selected, f.now),
                PollCycle::NotEligible { .. }
            ),
            "inactive quota admission must be NotEligible"
        );
        assert_eq!(f.watch().consecutive_vendor_failures, 0);
        assert!(f.requests().is_empty());
    }

    #[test]
    fn request_cap_is_a_cycle_outcome_not_a_panic() {
        let f = Fixture::new();
        let poller = TestPoller::new(f.engine.clone());
        let mut used = 8;
        assert!(
            matches!(poller.ci_read(PRINCIPAL, &f.watch(), RUN_READ, "pin-get_workflow_run", json!({}), &mut used, false), Err(ReadFailure::Cycle(PollCycle::Inconclusive { code })) if code == "ci_request_cap_exhausted")
        );
        assert!(f.requests().is_empty());
    }

    #[test]
    fn pr_headers_require_integer_identity_and_preserve_unsigned_numbers() {
        for number in [Value::Null, json!("42"), json!(u64::MAX)] {
            let f = Fixture::new();
            let response = json!({"items":[{"id":"pr-1","number":number,"updated_at":"2026-10-13T00:00:00Z"}],"next_cursor":"next"});
            let repository = PollRepository {
                name: "owner/repo".into(),
                event_name: crate::event_key::GITHUB_PR_CHANGED,
                repo_id: Some(101),
            };
            let watch = f.watch();
            let advance = SyncTokenStrategy::new(None).derive(&watch.cursor_state, &response);
            let result = TestPoller::new(f.engine.clone()).complete(
                PRINCIPAL,
                &watch,
                advance,
                f.now,
                Some("pull_request"),
                None,
                Some(&repository),
            );
            if number == json!(u64::MAX) {
                assert!(matches!(result, PollCycle::Completed { inserted: 1, .. }));
                assert_eq!(
                    f.markers()[0].headers.pr.as_deref(),
                    Some("18446744073709551615"),
                    "validated unsigned PR number must remain exact"
                );
            } else {
                assert!(
                    matches!(result, PollCycle::Suspended { reason } if reason == "event_identity_invalid")
                );
                assert!(
                    f.markers().is_empty(),
                    "null and quoted-string PR headers cannot be committed"
                );
            }
        }
    }

    #[test]
    fn ci_deactivation_between_selection_and_commit_is_not_eligible() {
        let f = Fixture::new();
        let before = f.watch();
        f.script.lock().unwrap().deactivate_at_request = Some((2, f.watch.subscription_id.clone()));
        assert_eq!(
            f.poll(0),
            PollCycle::NotEligible {
                reason: SUBSCRIPTION_NOT_ACTIVE.into()
            }
        );
        assert_eq!(
            f.script.lock().unwrap().requests.len(),
            2,
            "both discovery reads reached the commit boundary"
        );
        let after = f.watch();
        assert_eq!(after.cursor_state, before.cursor_state);
        assert_eq!(after.last_success_at_ms, before.last_success_at_ms);
        assert_eq!(
            after.consecutive_vendor_failures,
            before.consecutive_vendor_failures
        );
        assert!(f.markers().is_empty());
    }

    #[derive(Default)]
    struct Script {
        discovery: Vec<Value>,
        attempts: BTreeMap<(i64, i64), Value>,
        jobs: BTreeMap<(i64, i64), Vec<Value>>,
        failures: BTreeMap<(String, i64, i64, i64), String>,
        requests: Vec<TransportRequest>,
        deny_after_first_jobs: bool,
        deactivate_at_request: Option<(usize, String)>,
    }
    struct CheckedTransport {
        path: std::path::PathBuf,
        script: Arc<Mutex<Script>>,
        credentials: Arc<StubCredentialSource>,
    }
    impl Transport for CheckedTransport {
        fn dispatch(&self, request: TransportRequest, _: &ResolvedCredential) -> TransportResponse {
            let conn = rusqlite::Connection::open(&self.path).unwrap();
            let units: i64 = conn
                .query_row(
                    "SELECT COALESCE(SUM(requests),0) FROM github_actions_quota",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            let mut script = self.script.lock().unwrap();
            assert!(
                units >= (script.requests.len() + 1) as i64 && units <= 600,
                "CI HTTP must have a committed quota reservation"
            );
            let page = request
                .args
                .get("page")
                .and_then(Value::as_i64)
                .unwrap_or(1);
            let id = request
                .args
                .get("run_id")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let attempt = request
                .args
                .get("attempt_number")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let action = request.action.clone();
            script.requests.push(request.clone());
            if let Some((count, id)) = &script.deactivate_at_request {
                if script.requests.len() == *count {
                    assert_eq!(conn.execute("UPDATE trigger_subscriptions SET status='suspended' WHERE subscription_id=?1", [id]).unwrap(), 1);
                }
            }
            if let Some(code) = script.failures.get(&(action.clone(), id, attempt, page)) {
                // `local_not_sent` simulates a local refusal before sending.
                // `local_outcome_unknown` simulates an unknown request outcome.
                // Neither represents a definitive vendor failure.
                return match code.as_str() {
                    "local_not_sent" => TransportResponse::transient_not_sent(),
                    "local_outcome_unknown" => TransportResponse::unknown(),
                    code => TransportResponse::vendor_error(code),
                };
            }
            let body = match action.as_str() {
                "list_workflow_runs" => {
                    let created = request.args["created"].as_str().unwrap();
                    let matches = script
                        .discovery
                        .iter()
                        .filter(|run| {
                            let at = timestamp(run, "created_at").unwrap();
                            if let Some(from) = created.strip_prefix(">=") {
                                at >= iso8601::parse_to_millis(from).unwrap()
                            } else {
                                let (from, to) = created.split_once("..").unwrap();
                                at >= iso8601::parse_to_millis(from).unwrap()
                                    && at <= iso8601::parse_to_millis(to).unwrap()
                            }
                        })
                        .collect::<Vec<_>>();
                    json!({"total_count":matches.len(), "workflow_runs":matches.into_iter().skip(((page-1)*100) as usize).take(100).cloned().collect::<Vec<_>>() })
                }
                RUN_READ => script.attempts.get(&(id, attempt)).cloned().unwrap(),
                JOBS_READ => {
                    if script.deny_after_first_jobs {
                        self.credentials.set_error(
                            HANDLE,
                            CredentialError::Transient(TransientCredentialError::VaultLocked),
                        );
                    }
                    let jobs = script.jobs.get(&(id, attempt)).unwrap();
                    json!({"total_count":jobs.len(), "jobs":jobs.iter().skip(((page-1)*100) as usize).take(100).cloned().collect::<Vec<_>>()})
                }
                _ => panic!("unexpected CI action {action}"),
            };
            TransportResponse::success(body)
        }
    }
    type TestPoller = Poller<StubCredentialSource, CheckedTransport>;
    struct Fixture {
        path: Scratch,
        store: Arc<PlexusStore>,
        credentials: Arc<StubCredentialSource>,
        script: Arc<Mutex<Script>>,
        engine: GovernanceEngine<StubCredentialSource, CheckedTransport>,
        watch: TriggerSubscription,
        now: i64,
    }
    impl Fixture {
        fn new() -> Self {
            let path = Scratch::database("ci-runs");
            let store = Arc::new(
                crate::test_scratch::open_store(&StorageDescriptor {
                    module_id: "plexus".into(),
                    storage_namespace: path.to_string_lossy().into_owned(),
                    isolation: Isolation::Module,
                    backend: StorageBackend::Sqlite {
                        path: path.to_string_lossy().into_owned(),
                    },
                })
                .unwrap(),
            );
            let source =
                subc_jsonc::jsonc_to_json(include_str!("../../../../catalog/github_actions.jsonc"))
                    .expect("shipped catalog is valid JSONC");
            let manifest =
                crate::manifest::ingest_value(serde_json::from_str(&source).unwrap()).unwrap();
            store
                .upsert_manifest(crate::storage::CATALOG_PRINCIPAL, &manifest)
                .unwrap();
            store
                .insert_connection(
                    PRINCIPAL,
                    CONNECTION,
                    "github_actions",
                    "pending",
                    &json!({}),
                )
                .unwrap();
            for action in ["list_workflow_runs", RUN_READ, JOBS_READ, "get_repository"] {
                let schema = manifest
                    .manifest
                    .actions_baseline
                    .iter()
                    .find(|row| row.name == action)
                    .unwrap()
                    .http
                    .as_ref()
                    .unwrap()
                    .args_schema
                    .clone();
                store
                    .upsert_catalog_action(&CatalogActionInput {
                        connection_id: CONNECTION.into(),
                        principal: PRINCIPAL.into(),
                        name: action.into(),
                        title: None,
                        schema,
                        schema_hash: format!("pin-{action}"),
                        risk: "read".into(),
                        severity: "S2".into(),
                        ask_first: false,
                        status: "active".into(),
                        quarantine_reason: None,
                        reconciliation: None,
                    })
                    .unwrap();
            }
            let ticket = store
                .create_binding_ticket_bounded(
                    PRINCIPAL,
                    CONNECTION,
                    "credential_reference",
                    HANDLE,
                    &Ceiling::unrestricted_for_tests(),
                )
                .unwrap();
            store
                .connect_with_ticket(PRINCIPAL, &ticket.ticket_id)
                .unwrap()
                .unwrap();
            store
                .insert_grant(&GrantInput {
                    grant_id: "ci-poll".into(),
                    principal: PRINCIPAL.into(),
                    connection_id: CONNECTION.into(),
                    grantee_principal: PRINCIPAL.into(),
                    risk_ceiling: "read".into(),
                    action_selectors: vec![
                        "list_workflow_runs".into(),
                        RUN_READ.into(),
                        JOBS_READ.into(),
                    ],
                    authority_kind: crate::governance::AUTHORITY_POLL.into(),
                    expires_at: Some(now_ms() + 86_400_000),
                })
                .unwrap();
            let watch = store
                .subscribe_with_cursor_state(
                    PRINCIPAL,
                    CONNECTION,
                    "list_workflow_runs",
                    300,
                    &json!({}),
                    &json!({"owner":"OWNER","repo":"Repo"}),
                )
                .unwrap()
                .unwrap();
            let credentials = Arc::new(StubCredentialSource::default());
            credentials.set_success(HANDLE, b"ci-token".to_vec(), None, 1);
            let script = Arc::new(Mutex::new(Script::default()));
            let engine = GovernanceEngine::new(
                store.clone(),
                credentials.clone(),
                Arc::new(CheckedTransport {
                    path: path.to_path_buf(),
                    script: script.clone(),
                    credentials: credentials.clone(),
                }),
            );
            let fixture = Self {
                path,
                store,
                credentials,
                script,
                engine,
                watch,
                now: now_ms(),
            };
            // Most scenarios exercise an existing watch covering the retention
            // window. Fresh-watch tests set its creation time explicitly.
            fixture.set_created_at(fixture.now - AGE_FLOOR_MS);
            fixture
        }
        fn conn(&self) -> rusqlite::Connection {
            rusqlite::Connection::open(&*self.path).unwrap()
        }
        fn sql(&self, sql: &str) {
            self.conn().execute_batch(sql).unwrap();
        }
        fn watch(&self) -> TriggerSubscription {
            self.store
                .subscription(PRINCIPAL, &self.watch.subscription_id)
                .unwrap()
                .unwrap()
        }
        fn cursor(&self) -> Value {
            self.watch().cursor_state
        }
        fn set_cursor(&self, cursor: Value) {
            self.conn()
                .execute(
                    "UPDATE trigger_subscriptions SET cursor_state = ?1 WHERE subscription_id = ?2",
                    (cursor.to_string(), &self.watch.subscription_id),
                )
                .unwrap();
        }
        fn set_created_at(&self, created_at_ms: i64) {
            self.conn()
                .execute(
                    "UPDATE trigger_subscriptions SET created_at_ms = ?1 WHERE subscription_id = ?2",
                    (created_at_ms, &self.watch.subscription_id),
                )
                .unwrap();
        }
        fn poll(&self, tick: i64) -> PollCycle {
            // Re-create the executor and reload the persisted cursor each tick.
            TestPoller::new(self.engine.clone()).poll_ci_runs_at(
                PRINCIPAL,
                &self.watch(),
                self.now + tick * 300_000,
            )
        }
        fn poll_checked(&self, tick: i64) -> usize {
            let before = self.requests().len();
            let result = self.poll(tick);
            let count = self.requests().len() - before;
            assert!(count <= 8, "no CI poll exceeds 8 HTTP requests");
            match result {
                PollCycle::Completed { inserted, .. } => inserted,
                _ => panic!("{result:?}"),
            }
        }
        fn requests(&self) -> Vec<TransportRequest> {
            self.script.lock().unwrap().requests.clone()
        }
        fn add(&self, run: Value, jobs: Vec<Value>, discover: bool) {
            let key = (
                run["id"].as_i64().unwrap(),
                run["run_attempt"].as_i64().unwrap(),
            );
            let mut script = self.script.lock().unwrap();
            if discover {
                script.discovery.push(run.clone());
            } else if let Some(existing) = script.discovery.iter_mut().find(|existing| {
                existing["id"] == run["id"] && existing["run_attempt"] == run["run_attempt"]
            }) {
                *existing = run.clone();
            }
            script.attempts.insert(key, run);
            script.jobs.insert(key, jobs);
        }
        fn open(&self, runs: &[Value]) {
            let mut open = serde_json::Map::new();
            for (position, run) in runs.iter().enumerate() {
                let meta = metadata(run).unwrap();
                open.insert(format!("{}:{}",meta.run_id,meta.run_attempt), json!({"created_at":run["created_at"], "last_checked_ms":position+1, "run":meta}));
            }
            self.set_cursor(json!({"scanned_through_ms":self.now,"pinned":{},"open":open}));
        }
        fn events(&self) -> Vec<(String, Value, i64)> {
            let conn = self.conn();
            let mut statement = conn.prepare("SELECT item_kind, payload, activity_at_ms FROM trigger_events WHERE kind = 'event' ORDER BY rowid").unwrap();
            statement
                .query_map([], |row| {
                    Ok((
                        row.get(0)?,
                        serde_json::from_str(&row.get::<_, String>(1)?).unwrap(),
                        row.get(2)?,
                    ))
                })
                .unwrap()
                .map(Result::unwrap)
                .collect()
        }
        fn gaps(&self) -> Vec<Value> {
            let conn = self.conn();
            let mut statement = conn
                .prepare("SELECT gap_reason, gap_from_ms, gap_to_ms FROM trigger_events WHERE kind = 'gap' ORDER BY rowid")
                .unwrap();
            statement
                .query_map([], |row| {
                    Ok(json!({"reason":row.get::<_,String>(0)?, "from_ms":row.get::<_,i64>(1)?, "to_ms":row.get::<_,i64>(2)?}))
                })
                .unwrap()
                .map(Result::unwrap)
                .collect()
        }
        fn markers(&self) -> Vec<crate::storage::event_outbox::CanonicalEvent> {
            self.store.drain_event_outbox(1000).unwrap()
        }
        fn fail(&self, action: &str, id: i64, attempt: i64, page: i64, code: &str) {
            self.script
                .lock()
                .unwrap()
                .failures
                .insert((action.into(), id, attempt, page), code.into());
        }
    }
    fn run(id: i64, attempt: i64, created: i64, status: &str, conclusion: Option<&str>) -> Value {
        json!({"id":id,"run_attempt":attempt,"created_at":iso8601::format_millis(created),"run_started_at":iso8601::format_millis(created),"updated_at":iso8601::format_millis(created+60_000),
            "status":status,"conclusion":conclusion,"head_branch":"feature", "pull_requests":[{"number":42}],"event":"pull_request","repository":{"id":101}})
    }
    fn job(id: i64, completed: i64, conclusion: Option<&str>) -> Value {
        json!({"id":id,"status":"completed","conclusion":conclusion,"completed_at":iso8601::format_millis(completed)})
    }
    fn jobs(count: usize, completed: i64) -> Vec<Value> {
        (1..=count)
            .map(|id| job(id as i64, completed, Some("failure")))
            .collect()
    }

    /// The captured fork pull-request run, re-run by the operator: GitHub
    /// keeps the fork owner as `actor` and names the operator as
    /// `triggering_actor`. Ids, status and times are the fixture's own.
    fn fork_rerun(
        id: i64,
        attempt: i64,
        created: i64,
        status: &str,
        conclusion: Option<&str>,
    ) -> Value {
        let mut captured: Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/event-envelope-v2/poll_ci_run.json"
        ))
        .unwrap();
        let served = run(id, attempt, created, status, conclusion);
        for field in [
            "id",
            "run_attempt",
            "created_at",
            "run_started_at",
            "updated_at",
            "status",
            "conclusion",
        ] {
            captured[field] = served[field].clone();
        }
        captured["repository"]["id"] = json!(101);
        captured["actor"]["login"] = json!("octo-quartz");
        captured["triggering_actor"]["login"] = json!("ualtinok");
        captured
    }

    #[test]
    fn polled_ci_run_carries_workflow_identity_or_explicit_nulls() {
        for has_identity in [true, false] {
            let f = Fixture::new();
            let mut run = run(1, 1, f.now, "completed", Some("success"));
            if has_identity {
                run["workflow_id"] = json!(123456789);
                run["path"] = json!(".github/workflows/ci.yml");
            }
            f.add(run.clone(), vec![], true);
            assert_eq!(f.poll_checked(0), 1);
            assert_eq!(
                f.requests()
                    .iter()
                    .map(|request| request.action.as_str())
                    .collect::<Vec<_>>(),
                vec![
                    "list_workflow_runs",
                    "list_workflow_runs",
                    RUN_READ,
                    JOBS_READ
                ],
                "workflow identity must come from reads the poll already makes"
            );
            let markers = f.markers();
            assert_eq!(markers.len(), 1);
            let marker = &markers[0];
            assert_eq!(serde_json::from_str::<Value>(&marker.body).unwrap(), run);
            let envelope: Value =
                serde_json::from_str(marker.envelope_v2.as_deref().unwrap()).unwrap();
            assert_eq!(envelope["kind"], "ci_run");
            let (workflow_id, workflow_path) = if has_identity {
                (json!(123456789), json!(".github/workflows/ci.yml"))
            } else {
                (Value::Null, Value::Null)
            };
            assert_eq!(envelope.get("workflow_id"), Some(&workflow_id));
            assert_eq!(envelope.get("workflow_path"), Some(&workflow_path));
        }
    }

    #[test]
    fn polled_jobs_take_run_attribution_from_the_run_read_without_extra_requests() {
        let f = Fixture::new();
        f.add(
            fork_rerun(1, 2, f.now, "completed", Some("failure")),
            vec![
                job(5, f.now, Some("failure")),
                job(6, f.now, Some("success")),
            ],
            true,
        );
        assert_eq!(f.poll_checked(0), 3);
        assert_eq!(
            f.requests()
                .iter()
                .map(|request| request.action.as_str())
                .collect::<Vec<_>>(),
            vec![
                "list_workflow_runs",
                "list_workflow_runs",
                RUN_READ,
                JOBS_READ
            ],
            "run attribution must come from reads the poll already makes"
        );
        let markers = f.markers();
        assert_eq!(markers.len(), 3);
        for marker in &markers {
            let envelope: Value =
                serde_json::from_str(marker.envelope_v2.as_deref().unwrap()).unwrap();
            for (field, expected) in [
                ("actor", json!("octo-quartz")),
                ("triggering_actor", json!("ualtinok")),
                ("event", json!("pull_request_target")),
                ("head_repo_is_fork", json!(true)),
            ] {
                assert_eq!(
                    envelope[field], expected,
                    "{} envelope must carry the run's {field}",
                    envelope["kind"]
                );
            }
            // The v1 body of a job is unchanged: no attribution was added.
            let body: Value = serde_json::from_str(&marker.body).unwrap();
            if envelope["kind"] == "ci_job" {
                for field in ["actor", "triggering_actor", "event", "head_repo_is_fork"] {
                    assert!(body.get(field).is_none(), "v1 job body gained {field}");
                }
            }
        }
    }

    /// GitHub can end a run weeks after creating it. The run envelope carries
    /// the run's creation and start times, and the job envelope its own start
    /// and its run's creation time, all from reads the poll already makes.
    /// Missing values are `null`, and none of them feed the event keys.
    #[test]
    fn polled_ci_times_come_from_existing_reads_and_leave_event_keys_alone() {
        let mut keys = Vec::new();
        for has_times in [true, false] {
            let f = Fixture::new();
            let listed = run(1, 1, f.now, "completed", Some("failure"));
            let mut read = listed.clone();
            let mut failed = job(5, f.now, Some("failure"));
            let created_at = json!(iso8601::format_millis(f.now));
            let run_started_at = json!(iso8601::format_millis(f.now + 5_000));
            let started_at = json!(iso8601::format_millis(f.now + 10_000));
            if has_times {
                read["run_started_at"] = run_started_at.clone();
                failed["started_at"] = started_at.clone();
            } else {
                // Only the per-attempt run read, which the envelopes use,
                // lacks the times; the run list still needs created_at.
                for field in ["created_at", "run_started_at"] {
                    read.as_object_mut().unwrap().remove(field);
                }
            }
            f.add(listed, vec![failed], true);
            f.script
                .lock()
                .unwrap()
                .attempts
                .insert((1, 1), read.clone());
            assert_eq!(f.poll_checked(0), 2);
            assert_eq!(
                f.requests()
                    .iter()
                    .map(|request| request.action.as_str())
                    .collect::<Vec<_>>(),
                vec![
                    "list_workflow_runs",
                    "list_workflow_runs",
                    RUN_READ,
                    JOBS_READ
                ],
                "CI times must come from reads the poll already makes"
            );
            let markers = f.markers();
            let envelope = |kind: &str| {
                let marker = markers
                    .iter()
                    .find(|marker| {
                        serde_json::from_str::<Value>(marker.envelope_v2.as_deref().unwrap())
                            .unwrap()["kind"]
                            == kind
                    })
                    .unwrap();
                (
                    marker,
                    serde_json::from_str::<Value>(marker.envelope_v2.as_deref().unwrap()).unwrap(),
                )
            };
            let (run_marker, run_envelope) = envelope("ci_run");
            let (job_marker, job_envelope) = envelope("ci_job");
            assert_eq!(
                serde_json::from_str::<Value>(&run_marker.body).unwrap(),
                read,
                "the run v1 body is the run read, unchanged"
            );
            let null = Value::Null;
            let expect = |value: &Value| {
                if has_times {
                    value.clone()
                } else {
                    null.clone()
                }
            };
            assert_eq!(run_envelope.get("created_at"), Some(&expect(&created_at)));
            assert_eq!(
                run_envelope.get("run_started_at"),
                Some(&expect(&run_started_at))
            );
            assert_eq!(job_envelope.get("started_at"), Some(&expect(&started_at)));
            assert_eq!(
                job_envelope.get("run_created_at"),
                Some(&expect(&created_at)),
                "a job carries its run's created_at from the run read"
            );
            let job_body: Value = serde_json::from_str(&job_marker.body).unwrap();
            assert!(
                job_body.get("run_created_at").is_none(),
                "the v1 job body gains nothing"
            );
            keys.push((run_marker.event_key.clone(), job_marker.event_key.clone()));
        }
        assert_eq!(
            keys[0], keys[1],
            "event keys must not depend on the CI times"
        );
    }

    /// The new binary rewrites old cursors in place. Rolling back to a binary
    /// that only reads the old shape requires the pre-deploy store copy. The
    /// published job's v1 `run` object still has the old shape, frozen here.
    #[test]
    fn a_legacy_cursor_rewrites_to_compact_and_still_publishes_full_completion() {
        #[allow(dead_code)]
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct OlderRunMetadata {
            run_id: i64,
            run_attempt: i64,
            head_branch: Option<String>,
            pull_requests: Vec<Value>,
            event: String,
            repository_id: i64,
        }
        let f = Fixture::new();
        let pending = fork_rerun(1, 2, f.now, "in_progress", None);
        f.open(std::slice::from_ref(&pending));
        f.add(pending, vec![], false);
        assert_eq!(f.poll_checked(0), 0);
        assert_eq!(
            f.cursor()["open"]["1:2"],
            json!({
                "created": f.now, "repo": 101, "checked": f.now + 1,
            })
        );

        let completed = fork_rerun(1, 2, f.now, "completed", Some("failure"));
        let mut failed_job = job(5, f.now, Some("failure"));
        failed_job["steps"] = json!([
            {"name": "Set up job", "conclusion": "success"},
            {"name": "Test", "conclusion": "failure"},
            {"name": "Upload", "conclusion": null},
        ]);
        f.add(completed.clone(), vec![failed_job], false);
        assert_eq!(f.poll_checked(1), 2);
        assert_eq!(f.cursor()["open"], json!({}));

        // GitHub's addresses of accounts and repositories aren't stored.
        // Everything else of the run is.
        let mut stored_run = completed.clone();
        stored_run["actor"] = json!({"id": 182647350, "login": "octo-quartz", "type": "Bot"});
        stored_run["triggering_actor"] =
            json!({"id": 182647350, "login": "ualtinok", "type": "Bot"});
        stored_run["repository"] = json!({
            "id": 101, "name": "magic-context", "full_name": "cortexkit/magic-context",
            "private": false, "fork": false,
        });
        stored_run["head_repository"] = json!({
            "id": 1269197865, "name": "magic-context", "full_name": "octo-quartz/magic-context",
            "private": false, "fork": true,
        });
        let body_of = |wanted: &str| {
            f.events()
                .into_iter()
                .find(|(kind, _, _)| kind == wanted)
                .unwrap()
                .1
        };
        assert_eq!(body_of("ci_run"), stored_run);
        let run_marker = f
            .markers()
            .into_iter()
            .find(|marker| marker.event_name == RUN_EVENT)
            .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&run_marker.body).unwrap(),
            stored_run
        );
        assert_eq!(
            run_marker.digest,
            crate::jcs::sha256_hex(run_marker.body.as_bytes()),
            "the digest is of the text that is delivered"
        );

        let job_body = body_of("ci_job");
        assert!(job_body.get("steps").is_none(), "{job_body}");
        serde_json::from_value::<OlderRunMetadata>(job_body["run"].clone())
            .expect("an older binary must read the stored job's run object");
        assert_eq!(job_body["run"]["pull_requests"], completed["pull_requests"]);
        let job_marker = f
            .markers()
            .into_iter()
            .find(|m| m.event_name == crate::event_key::GITHUB_CI_JOB_FAILED)
            .unwrap();
        let envelope: Value =
            serde_json::from_str(job_marker.envelope_v2.as_deref().unwrap()).unwrap();
        assert_eq!(envelope["actor"], "octo-quartz");
        assert_eq!(envelope["triggering_actor"], "ualtinok");
        assert_eq!(envelope["steps_run"], 2, "counted before the steps go");
    }

    #[test]
    fn fresh_watch_rescan_drops_preexisting_attempts_without_events() {
        let f = Fixture::new();
        f.set_created_at(f.now);
        f.set_cursor(json!({
            "scanned_through_ms": f.now,
            "rescan_from_ms": f.now - 7 * 86_400_000,
            "rescan_to_ms": f.now,
        }));
        for (id, age, conclusion) in [
            (1, 7 * 86_400_000, "failure"),
            (2, AGE_FLOOR_MS - 60_000, "failure"),
            (3, 86_400_000, "success"),
        ] {
            f.add(
                run(id, 1, f.now - age, "completed", Some(conclusion)),
                vec![job(id, f.now - age + 30_000, Some(conclusion))],
                true,
            );
        }
        assert_eq!(
            f.poll_checked(0),
            0,
            "attempts completed before watch creation must not publish"
        );
        assert!(f.events().is_empty());
        assert!(f.markers().is_empty());
        assert!(f.cursor()["open"].as_object().unwrap().is_empty());
        assert!(f.requests().iter().all(|r| r.action != JOBS_READ));
        assert_eq!(f.poll_checked(1), 0);
        assert!(f.events().is_empty());
        assert!(f.requests().iter().all(|r| r.action != RUN_READ), "historical completions must be filtered during discovery, before spending progress reads");
    }

    #[test]
    fn fresh_watch_rejects_preexisting_attempts_from_overlap_and_saved_cursor() {
        for discover in [true, false] {
            let f = Fixture::new();
            f.set_created_at(f.now);
            let mut r = run(1, 1, f.now - 1_000, "completed", Some("failure"));
            r["updated_at"] = json!(iso8601::format_millis(f.now - 1));
            f.add(r.clone(), jobs(1, f.now - 1), discover);
            if discover {
                f.set_cursor(json!({"scanned_through_ms": f.now}));
            } else {
                f.open(&[r]);
            }
            assert_eq!(f.poll_checked(0), 0, "discovery enabled: {discover}");
            assert!(f.events().is_empty());
            assert!(f.markers().is_empty());
            assert!(f.cursor()["open"].as_object().unwrap().is_empty());
            assert!(f.requests().iter().all(|r| r.action != JOBS_READ));
        }
    }

    #[test]
    fn fresh_watch_reports_reruns_completed_at_or_after_creation() {
        for delay in [0, 1_000] {
            let f = Fixture::new();
            f.set_created_at(f.now);
            f.set_cursor(json!({"scanned_through_ms": f.now}));
            let mut r = run(1, 2, f.now - 86_400_000, "completed", Some("failure"));
            r["run_started_at"] = json!(iso8601::format_millis(f.now));
            r["updated_at"] = json!(iso8601::format_millis(f.now + delay));
            f.add(r, jobs(1, f.now + delay), true);
            assert_eq!(f.poll_checked(1), 2);
            assert_eq!(f.markers().len(), 2);
            assert_eq!(f.poll_checked(2), 0);
            assert_eq!(f.events().len(), 2);
        }
    }

    #[test]
    fn fresh_watch_reports_preexisting_in_flight_failure() {
        for discover in [true, false] {
            for delay in [0, 1_000] {
                let f = Fixture::new();
                f.set_created_at(f.now);
                f.set_cursor(json!({"scanned_through_ms": f.now}));
                let mut r = run(1, 1, f.now - 86_400_000, "completed", Some("failure"));
                r["updated_at"] = json!(iso8601::format_millis(f.now + delay));
                f.add(r.clone(), jobs(1, f.now + delay), discover);
                if !discover {
                    f.open(&[r]);
                }
                assert_eq!(f.poll_checked(1), 2);
                assert!(f.requests().iter().any(|r| r.action == JOBS_READ));
                let markers = f.markers();
                assert_eq!(markers.len(), 2);
                assert!(markers.iter().any(|m| m.event_name == RUN_EVENT));
                assert!(markers
                    .iter()
                    .any(|m| m.event_name == crate::event_key::GITHUB_CI_JOB_FAILED));
                assert_eq!(f.events().len(), 2);
            }
        }
    }

    /// The watch was made while the clock was a day fast. Everything would have
    /// ended before it for a day.
    #[test]
    fn a_watch_that_starts_tomorrow_hears_what_happens_today() {
        const MINUTE: i64 = 60_000;
        for (ahead, goes_back) in [(24 * 60 * MINUTE, true), (9 * MINUTE, false)] {
            let f = Fixture::new();
            let start = f.now + ahead;
            f.set_created_at(start);
            f.set_cursor(json!({"scanned_through_ms": start}));
            assert_eq!(f.poll_checked(0), 0);
            let expected = if goes_back { f.now } else { start };
            assert_eq!(f.watch().created_at_ms, expected);
            assert_eq!(f.cursor()["scanned_through_ms"], f.now);

            // It ends a minute after `f.now`.
            f.add(
                run(1, 1, f.now, "completed", Some("failure")),
                jobs(1, f.now + MINUTE),
                true,
            );
            let read = f.poll_checked(1);
            assert_eq!(read, if goes_back { 2 } else { 0 }, "{ahead} ms ahead");
            assert_eq!(f.watch().created_at_ms, expected);
            assert_eq!(f.gaps().len(), usize::from(goes_back));
        }
    }

    /// Another computer made the watch while its clock was a day fast, and put
    /// the shared position right later. The start that this computer got from
    /// it is still wrong when it takes the watch over.
    #[test]
    fn a_start_ahead_of_a_good_position_goes_back_to_the_position() {
        const HOUR: i64 = 3_600_000;
        let f = Fixture::new();
        let read_until = f.now - HOUR;
        f.set_created_at(f.now + 24 * HOUR);
        f.set_cursor(json!({"scanned_through_ms": read_until}));
        let ended = f.now - HOUR / 2;
        f.add(
            run(1, 1, ended - 60_000, "completed", Some("failure")),
            jobs(1, ended),
            true,
        );
        assert_eq!(f.poll_checked(0), 2);
        assert_eq!(f.watch().created_at_ms, read_until);
        assert_eq!(f.cursor()["scanned_through_ms"], f.now);
        assert_eq!(f.poll_checked(1), 0);
        assert_eq!(f.watch().created_at_ms, read_until);
        assert!(f.gaps().is_empty(), "nothing was passed over");
    }

    #[test]
    fn fresh_watch_keeps_preexisting_in_progress_attempts() {
        let f = Fixture::new();
        f.set_created_at(f.now);
        let mut r = run(1, 1, f.now - 86_400_000, "in_progress", None);
        r["updated_at"] = Value::Null;
        f.add(r.clone(), jobs(1, f.now + 60_000), true);
        assert_eq!(f.poll_checked(1), 1);
        assert_eq!(f.cursor()["open"].as_object().unwrap().len(), 1);
        let markers = f.markers();
        assert_eq!(markers.len(), 1);
        assert_eq!(
            markers[0].event_name,
            crate::event_key::GITHUB_CI_JOB_FAILED
        );

        r["status"] = json!("completed");
        r["conclusion"] = json!("failure");
        r["updated_at"] = json!(iso8601::format_millis(f.now + 120_000));
        f.add(r, jobs(1, f.now + 60_000), false);
        assert_eq!(f.poll_checked(2), 1);
        assert!(f.cursor()["open"].as_object().unwrap().is_empty());
        assert_eq!(f.events().len(), 2);
    }

    #[test]
    fn existing_watch_reports_attempts_started_before_its_latest_scan() {
        let f = Fixture::new();
        f.set_cursor(json!({"scanned_through_ms": f.now}));
        f.add(
            run(1, 1, f.now - 86_400_000, "completed", Some("failure")),
            jobs(1, f.now - 86_340_000),
            true,
        );
        assert_eq!(f.poll_checked(0), 2);
        assert_eq!(f.markers().len(), 2);
        assert_eq!(f.poll_checked(1), 0);
        assert_eq!(f.events().len(), 2);
    }

    #[test]
    fn missing_or_invalid_completion_time_rejects_response_without_events() {
        for completed in [None, Some(Value::Null), Some(json!("invalid"))] {
            for conclusion in [Some("failure"), None] {
                let f = Fixture::new();
                let mut r = run(1, 1, f.now, "completed", conclusion);
                if let Some(completed) = &completed {
                    r["updated_at"] = completed.clone();
                } else {
                    r.as_object_mut().unwrap().remove("updated_at");
                }
                f.add(r, jobs(1, f.now), true);
                assert!(
                    matches!(f.poll(0), PollCycle::VendorFailed { code } if code == "response_shape_invalid")
                );
                assert!(f.events().is_empty());
                assert!(f.markers().is_empty());
                assert!(f.requests().iter().all(|r| r.action != JOBS_READ));
            }
        }
    }

    #[test]
    fn all_conclusions_and_completion_states_map_through_the_real_poll() {
        for conclusion in [
            None,
            Some("failure"),
            Some("timed_out"),
            Some("success"),
            Some("neutral"),
            Some("cancelled"),
            Some("skipped"),
            Some("stale"),
            Some("action_required"),
            Some("startup_failure"),
            Some("future_vendor_conclusion"),
        ] {
            for status in ["completed", "in_progress"] {
                let f = Fixture::new();
                let r = run(1, 1, f.now, status, conclusion);
                let mut j = job(5, f.now, conclusion);
                j["status"] = json!(status);
                f.add(r, vec![j], true);
                let completed = usize::from(status == "completed" && conclusion.is_some());
                let expected = completed * if conclusion == Some("skipped") { 1 } else { 2 };
                assert_eq!(f.poll_checked(0), expected, "{status} {conclusion:?}");
                assert_eq!(f.events().len(), expected);
                if expected != 0 {
                    let markers = f.markers();
                    let expected_job = if matches!(conclusion, Some("failure" | "timed_out")) {
                        crate::event_key::GITHUB_CI_JOB_FAILED
                    } else {
                        crate::event_key::GITHUB_CI_JOB_COMPLETED
                    };
                    assert_eq!(
                        markers.iter().any(|m| m.event_name == expected_job),
                        expected == 2
                    );
                    assert!(markers.iter().any(|m| m.event_name == RUN_EVENT));
                    for marker in markers {
                        assert_eq!(marker.headers.conclusion.as_deref(), conclusion);
                    }
                }
            }
        }
    }

    #[test]
    fn early_and_late_jobs_publish_without_a_time_watermark_and_startup_has_one_notice() {
        for startup in [false, true] {
            let f = Fixture::new();
            if startup {
                f.add(
                    run(1, 1, f.now, "completed", Some("startup_failure")),
                    vec![],
                    true,
                );
                assert_eq!(f.poll_checked(0), 1);
                assert_eq!(f.markers()[0].event_name, RUN_EVENT);
                continue;
            }
            f.add(
                run(1, 1, f.now, "in_progress", None),
                vec![job(1, f.now, Some("failure")), job(2, f.now, None)],
                true,
            );
            assert_eq!(
                f.poll_checked(0),
                1,
                "early failed job publishes before the run"
            );
            f.add(
                run(1, 1, f.now, "completed", Some("failure")),
                vec![
                    job(1, f.now, Some("failure")),
                    job(2, f.now - 60_000, Some("failure")),
                ],
                false,
            );
            assert_eq!(
                f.poll_checked(1),
                2,
                "different job id with earlier completion still publishes"
            );
            assert!(f.cursor()["open"].as_object().unwrap().is_empty());
            for tick in 2..=3 {
                assert_eq!(f.poll_checked(tick), 0);
            }
            assert_eq!(
                f.requests()
                    .iter()
                    .filter(|r| r.action == JOBS_READ)
                    .count(),
                2
            );
            assert_eq!(
                f.events()
                    .iter()
                    .map(|(k, _, _)| k.as_str())
                    .collect::<Vec<_>>(),
                vec!["ci_job", "ci_job", "ci_run"]
            );
        }
    }

    #[test]
    fn discovery_outage_reruns_and_open_attempt_overlap_survive_restart() {
        for scenario in ["outage", "rerun", "overlap"] {
            let f = Fixture::new();
            let created = f.now - 20 * 60_000;
            let first = run(1, 1, created, "completed", Some("success"));
            let second = run(1, 2, created, "in_progress", None);
            f.set_cursor(json!({"scanned_through_ms":f.now-30*60_000,"open":{},"pinned":{}}));
            match scenario {
                "outage" => f.add(
                    first.clone(),
                    vec![job(1, created + 5 * 60_000, Some("success"))],
                    true,
                ),
                "rerun" => f.add(second.clone(), vec![job(2, f.now, Some("failure"))], true),
                _ => {
                    f.add(first.clone(), vec![job(1, f.now, Some("success"))], false);
                    f.open(&[first]);
                    f.add(second.clone(), vec![job(2, f.now, Some("failure"))], true);
                }
            }
            assert_eq!(
                f.poll_checked(0),
                if scenario == "outage" {
                    2
                } else if scenario == "overlap" {
                    3
                } else {
                    1
                }
            );
            if scenario != "outage" {
                f.add(
                    run(1, 2, created, "completed", Some("failure")),
                    vec![job(2, f.now, Some("failure"))],
                    false,
                );
                assert_eq!(f.poll_checked(1), 1);
                assert_eq!(
                    f.events()
                        .iter()
                        .filter(|(k, b, _)| k == "ci_job" && b["run"]["run_attempt"] == 2)
                        .count(),
                    1
                );
            }
            assert!(f.requests()[0].args["created"]
                .as_str()
                .unwrap()
                .starts_with(">="));
            if scenario == "outage" {
                assert_eq!(
                    f.requests()[0].args["created"],
                    format!(">={}", iso8601::format_millis(f.now - 40 * 60_000))
                );
            }
        }
    }

    #[test]
    fn discovery_page_cap_and_outage_gaps_are_independent_and_atomic() {
        for (count, outage) in [(200, false), (201, false), (201, true)] {
            let f = Fixture::new();
            let scanned = if outage {
                f.now - 8 * 24 * 3_600_000
            } else {
                f.now - 300_000
            };
            f.set_cursor(json!({"scanned_through_ms":scanned,"pinned":{},"open":{}}));
            for id in 1..=count {
                // All runs are recent. When there are more than 100, they
                // overflow the single page of recently created runs a poll
                // reads. The rotating rescan page will pick up the overflow on
                // later polls, but this poll must still record a
                // `ci_runs_page_cap` coverage gap for the interval the first
                // page could not cover.
                f.add(run(id, 1, f.now - id * 1000, "waiting", None), vec![], true);
            }
            assert_eq!(f.poll_checked(0), 0);
            assert!(f.requests().len() <= 8);
            let gaps = f.gaps();
            assert_eq!(gaps.len(), usize::from(count > 100) + usize::from(outage));
            if count > 100 {
                let g = gaps
                    .iter()
                    .find(|g| g["reason"] == "ci_runs_page_cap")
                    .unwrap();
                assert_eq!(g["from_ms"], scanned - 600_000);
                assert_eq!(g["to_ms"], f.now - 100_000);
            }
            if outage {
                let g = gaps
                    .iter()
                    .find(|g| g["reason"] == "ci_runs_outage")
                    .unwrap();
                assert_eq!(g["from_ms"], scanned);
                assert_eq!(g["to_ms"], f.now - AGE_FLOOR_MS);
            }
            assert_eq!(f.cursor()["scanned_through_ms"], f.now);
        }
    }

    #[test]
    fn idle_and_already_marked_runs_only_discover_and_completed_attempt_reads_jobs_once() {
        for scenario in ["idle", "complete", "replacement"] {
            let f = Fixture::new();
            if scenario != "idle" {
                f.add(
                    run(1, 1, f.now, "completed", Some("failure")),
                    vec![job(1, f.now, Some("failure"))],
                    true,
                );
            }
            for tick in 0..3 {
                assert_eq!(
                    f.poll_checked(tick),
                    if tick == 0 && scenario != "idle" {
                        2
                    } else {
                        0
                    }
                );
            }
            assert_eq!(
                f.requests()
                    .iter()
                    .filter(|r| r.action == JOBS_READ)
                    .count(),
                usize::from(scenario != "idle")
            );
            if scenario == "replacement" {
                let replacement = f
                    .store
                    .subscribe_with_cursor_state(
                        PRINCIPAL,
                        CONNECTION,
                        "list_workflow_runs",
                        300,
                        &json!({}),
                        &json!({"owner":"OWNER","repo":"Repo"}),
                    )
                    .unwrap()
                    .unwrap();
                let before = f.requests().len();
                assert_eq!(
                    TestPoller::new(f.engine.clone()).poll_ci_runs_at(
                        PRINCIPAL,
                        &replacement,
                        f.now + 900_000
                    ),
                    PollCycle::Completed {
                        inserted: 0,
                        duplicates: 0
                    }
                );
                assert_eq!(
                    f.requests().len() - before,
                    2,
                    "marker owned by the predecessor avoids all progress reads"
                );
            }
        }
    }

    #[test]
    fn least_recently_checked_progress_rotates_mixed_sizes_and_bursts_after_restart() {
        for scenario in ["newest", "mixed", "burst"] {
            let f = Fixture::new();
            match scenario {
                "newest" => {
                    let mut waiting = Vec::new();
                    for id in 1..=6 {
                        let r = run(id, 1, f.now, "waiting", None);
                        waiting.push(r.clone());
                        f.add(r, vec![job(id, f.now, None)], false);
                    }
                    f.open(&waiting);
                    f.add(
                        run(7, 1, f.now, "completed", Some("failure")),
                        vec![job(7, f.now, Some("failure"))],
                        true,
                    );
                    assert_eq!(
                        f.poll_checked(0),
                        2,
                        "never checked completion ranks ahead of waiting attempts"
                    );
                    assert_eq!(f.requests()[2].args["run_id"], 7);
                }
                "mixed" => {
                    let a = run(1, 1, f.now, "waiting", None);
                    let b = run(2, 1, f.now, "completed", Some("failure"));
                    f.open(&[a.clone(), b.clone()]);
                    f.add(a, vec![job(900, f.now, None)], false);
                    f.add(b, jobs(500, f.now), false);
                    assert_eq!(f.poll_checked(0), 0);
                    assert_eq!(
                        f.cursor()["open"]["2:1"]["checked"],
                        f.now,
                        "skip stamps start time only"
                    );
                    assert_eq!(
                        f.cursor()["open"]["1:1"]["checked"],
                        f.now + 1,
                        "fully checked waiting attempt ranks behind skip"
                    );
                    assert_eq!(
                        f.poll_checked(1),
                        501,
                        "five-page attempt is served whole after restart"
                    );
                    assert_eq!(
                        f.requests()
                            .iter()
                            .skip(5)
                            .find(|r| r.action == RUN_READ)
                            .unwrap()
                            .args["run_id"],
                        2
                    );
                    assert_eq!(f.cursor()["open"].as_object().unwrap().len(), 1);
                }
                _ => {
                    for id in 1..=6 {
                        f.add(
                            run(id, 1, f.now, "completed", Some("failure")),
                            jobs(250, f.now)
                                .into_iter()
                                .map(|mut j| {
                                    j["id"] = json!(id * 1000 + j["id"].as_i64().unwrap());
                                    j
                                })
                                .collect(),
                            true,
                        );
                    }
                    for tick in 0..6 {
                        f.poll_checked(tick);
                    }
                    assert_eq!(
                        f.events().len(),
                        6 * 251,
                        "every completion survives capped burst polls and restarts"
                    );
                    assert!(f.cursor()["open"].as_object().unwrap().is_empty());
                }
            }
            let cursor = f.cursor();
            assert_eq!(cursor.as_object().unwrap().len(), 6);
            for entry in cursor["open"].as_object().unwrap().values() {
                assert!(entry.get("created").is_some());
                assert!(entry.get("repo").is_some());
                assert!(entry.get("run").is_none());
            }
        }
    }

    #[test]
    fn full_progress_budget_and_queue_ties_are_deterministic_after_restart() {
        for scenario in ["two_discovery_pages", "queue_ties"] {
            let f = Fixture::new();
            if scenario == "two_discovery_pages" {
                f.add(
                    run(999, 1, f.now, "completed", Some("failure")),
                    jobs(500, f.now),
                    true,
                );
                for id in 1..=200 {
                    f.add(
                        run(id, 1, f.now - AGE_FLOOR_MS - 1, "waiting", None),
                        vec![],
                        true,
                    );
                }
                assert_eq!(
                    f.poll_checked(0),
                    501,
                    "first attempt fits the full five-page progress budget"
                );
                assert_eq!(f.requests().len(), 8);
                assert_eq!(
                    f.requests()
                        .iter()
                        .filter(|r| r.action == "list_workflow_runs")
                        .count(),
                    2
                );
                assert_eq!(
                    f.requests()
                        .iter()
                        .filter(|r| r.action == JOBS_READ)
                        .count(),
                    5
                );
                assert_eq!(f.poll_checked(1), 0);
                assert!(f.cursor()["open"].as_object().unwrap().is_empty());
            } else {
                let runs = [
                    run(2, 1, f.now, "waiting", None),
                    run(10, 1, f.now, "waiting", None),
                    run(1, 1, f.now - 1, "waiting", None),
                ];
                f.open(&runs);
                let mut cursor = f.cursor();
                for entry in cursor["open"].as_object_mut().unwrap().values_mut() {
                    entry["last_checked_ms"] = json!(1);
                }
                f.set_cursor(cursor);
                for r in runs {
                    f.add(r, vec![], false);
                }
                for tick in 0..2 {
                    let before = f.requests().len();
                    assert_eq!(f.poll_checked(tick), 0);
                    let requests = f.requests();
                    let ids = requests[before..]
                        .iter()
                        .filter(|r| r.action == RUN_READ)
                        .map(|r| r.args["run_id"].as_i64().unwrap())
                        .collect::<Vec<_>>();
                    assert_eq!(
                        ids,
                        vec![1, 10, 2],
                        "ties break by created_at then string key, not discovery order"
                    );
                }
            }
        }
    }

    #[test]
    fn oversized_attempts_never_publish_jobs_or_block_other_attempts() {
        for terminal in [false, true] {
            let f = Fixture::new();
            f.add(
                run(
                    1,
                    1,
                    f.now,
                    if terminal { "completed" } else { "waiting" },
                    if terminal { Some("failure") } else { None },
                ),
                jobs(501, f.now),
                true,
            );
            f.add(
                run(2, 1, f.now, "completed", Some("failure")),
                vec![job(900, f.now, Some("failure"))],
                true,
            );
            assert_eq!(f.poll_checked(0), if terminal { 3 } else { 2 });
            assert_eq!(
                f.events().iter().filter(|(k, _, _)| k == "ci_job").count(),
                1
            );
            assert_eq!(
                f.events().iter().find(|(k, _, _)| k == "ci_job").unwrap().1["id"],
                900
            );
            assert_eq!(
                f.requests()
                    .iter()
                    .filter(|r| r.action == JOBS_READ && r.args["run_id"] == 1)
                    .count(),
                1
            );
            if !terminal {
                assert_eq!(f.gaps().len(), 0);
                f.add(
                    run(1, 1, f.now, "completed", Some("failure")),
                    jobs(501, f.now),
                    false,
                );
                assert_eq!(f.poll_checked(1), 1);
            }
            let gap = &f.gaps()[0];
            assert_eq!(gap["reason"], "ci_attempt_too_large");
            assert_eq!(gap["from_ms"], f.now);
            assert_eq!(gap["to_ms"], f.now + 60_000);
            assert!(f.cursor()["open"].as_object().unwrap().is_empty());
        }
    }

    #[test]
    fn vanished_and_expired_attempts_are_removed_without_vendor_failure_and_other_reads_continue() {
        for action in [RUN_READ, JOBS_READ, "jobs_later", "expired"] {
            let f = Fixture::new();
            let before = TestPoller::ci_metrics();
            f.add(
                run(
                    1,
                    1,
                    if action == "expired" {
                        f.now - AGE_FLOOR_MS - 1
                    } else {
                        f.now
                    },
                    "waiting",
                    None,
                ),
                if action == "jobs_later" {
                    jobs(101, f.now)
                } else {
                    vec![]
                },
                true,
            );
            f.add(
                run(2, 1, f.now, "completed", Some("failure")),
                vec![job(2, f.now, Some("failure"))],
                true,
            );
            if action == "expired" {
                f.open(&[run(1, 1, f.now - AGE_FLOOR_MS - 1, "waiting", None)]);
            }
            if action != "expired" {
                f.fail(
                    if action == "jobs_later" {
                        JOBS_READ
                    } else {
                        action
                    },
                    1,
                    1,
                    if action == "jobs_later" { 2 } else { 1 },
                    "http_404",
                );
            }
            assert_eq!(f.poll_checked(0), 2);
            assert!(f.cursor()["open"].as_object().unwrap().is_empty());
            assert_eq!(f.watch().status, "active");
            assert_eq!(f.watch().consecutive_vendor_failures, 0);
            let counter = if action == "expired" {
                "runs_expired"
            } else {
                "runs_vanished"
            };
            if action == "expired" {
                assert!(
                    TestPoller::ci_metrics()[counter].as_u64().unwrap()
                        > before[counter].as_u64().unwrap()
                );
            } else {
                assert_eq!(
                    TestPoller::ci_metrics()[counter].as_u64().unwrap(),
                    before[counter].as_u64().unwrap() + 1
                );
            }
        }
    }

    #[test]
    fn any_later_read_failure_commits_no_partial_state_and_restart_delivers_every_completion() {
        for action in ["list_workflow_runs", RUN_READ, JOBS_READ] {
            let f = Fixture::new();
            f.add(
                run(1, 1, f.now, "completed", Some("failure")),
                vec![job(501, f.now, Some("failure"))],
                true,
            );
            f.add(
                run(2, 1, f.now, "completed", Some("failure")),
                jobs(101, f.now),
                true,
            );
            let page = if action == JOBS_READ { 2 } else { 1 };
            f.fail(
                action,
                if action == "list_workflow_runs" { 0 } else { 2 },
                if action == "list_workflow_runs" { 0 } else { 1 },
                page,
                "http_503",
            );
            let before = f.cursor();
            assert!(matches!(f.poll(0), PollCycle::VendorFailed { .. }));
            assert_eq!(
                f.cursor(),
                before,
                "failed cycle leaves cursor and pins unchanged"
            );
            assert!(f.events().is_empty());
            assert!(f.gaps().is_empty());
            assert!(f.markers().is_empty());
            assert_eq!(f.watch().consecutive_vendor_failures, 1);
            assert!(f.store.repo_id_cache("owner/repo").unwrap().is_none());
            f.script.lock().unwrap().failures.clear();
            assert_eq!(f.poll_checked(1), 104);
            assert_eq!(f.watch().consecutive_vendor_failures, 0);
        }
    }

    #[test]
    fn age_floor_refuses_old_jobs_and_runs_but_not_distinct_recent_late_failures() {
        let f = Fixture::new();
        f.set_created_at(f.now - AGE_FLOOR_MS - 2);
        let mut r = run(1, 1, f.now, "completed", Some("failure"));
        r["updated_at"] = json!(iso8601::format_millis(f.now - AGE_FLOOR_MS - 1));
        f.add(
            r,
            vec![
                job(1, f.now - AGE_FLOOR_MS - 1, Some("failure")),
                job(2, f.now - AGE_FLOOR_MS, Some("failure")),
            ],
            true,
        );
        assert_eq!(f.poll_checked(0), 1);
        assert_eq!(f.events()[0].1["id"], 2);
        assert_eq!(f.events()[0].2, f.now - AGE_FLOOR_MS);
        assert!(f.cursor()["open"].as_object().unwrap().is_empty());
    }

    #[test]
    fn admission_defers_without_dispatch_attempt_stamp_or_vendor_failure() {
        let f = Fixture::new();
        f.sql(&format!(
            "INSERT INTO github_actions_quota WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<306) SELECT 'full-'||x, {}, CASE WHEN x<=299 THEN 8 ELSE 1 END FROM n",
            f.now
        ));
        let before = f.watch();
        let count = TestPoller::ci_metrics()["ci_polls_deferred"]
            .as_u64()
            .unwrap();
        assert!(matches!(f.poll(0), PollCycle::Deferred { .. }));
        assert!(f.requests().is_empty());
        let after = f.watch();
        assert_eq!(after.cursor_state, before.cursor_state);
        assert_eq!(after.last_polled_at_ms, before.last_polled_at_ms);
        assert_eq!(after.consecutive_vendor_failures, 0);
        assert!(
            TestPoller::ci_metrics()["ci_polls_deferred"]
                .as_u64()
                .unwrap()
                > count
        );
    }

    #[test]
    fn hand_made_pins_and_every_page_authorization_are_audited_and_schema_drift_suspends() {
        for action in [RUN_READ, JOBS_READ] {
            let f = Fixture::new();
            assert_eq!(
                TestPoller::new(f.engine.clone()).poll_once(PRINCIPAL, &f.watch.subscription_id),
                PollCycle::Completed {
                    inserted: 0,
                    duplicates: 0
                }
            );
            assert_eq!(f.cursor()["pinned"][action], format!("pin-{action}"));
            f.add(
                run(1, 1, f.now, "completed", Some("failure")),
                jobs(101, f.now),
                true,
            );
            f.sql(&format!(
                "UPDATE catalog_actions SET schema_hash='drifted' WHERE name='{action}'"
            ));
            let before = f.requests().len();
            assert!(
                matches!(f.poll(1),PollCycle::Suspended { reason } if reason.contains("schema"))
            );
            assert_eq!(f.watch().consecutive_vendor_failures, 0);
            assert_eq!(f.watch().status, "suspended");
            assert!(f.events().is_empty());
            assert_eq!(
                f.requests().len() - before,
                if action == RUN_READ { 2 } else { 3 },
                "pinned mismatch is refused before dispatch"
            );
        }
        let f = Fixture::new();
        f.add(
            run(1, 1, f.now, "completed", Some("success")),
            jobs(201, f.now),
            true,
        );
        assert_eq!(f.poll_checked(0), 202);
        let audit = f.store.list_audit(PRINCIPAL).unwrap();
        let rows = audit
            .iter()
            .filter(|r| r.outcome.is_some())
            .collect::<Vec<_>>();
        assert_eq!(
            rows.len(),
            f.requests().len(),
            "every page has its own dispatch audit row"
        );
        assert!(rows
            .iter()
            .all(|r| r.actor == format!("trigger:{}", f.watch.subscription_id)));
        assert_eq!(
            rows.iter()
                .filter(|r| r.action.as_deref() == Some(JOBS_READ))
                .count(),
            3
        );
    }

    /// Revoking permission to list jobs suspends the subscription only when a
    /// poll needs a jobs page. A locked credential vault on a later jobs page
    /// instead makes the cycle inconclusive: commit no events or cursor changes
    /// and do not increase consecutive vendor failures. Local credential errors
    /// must not trigger the polling stop that requires operator recovery.
    /// After the vault recovers, the next poll inserts all 102 fixture events.
    #[test]
    fn revoked_jobs_selector_is_checked_only_when_used_and_transient_denial_is_inconclusive() {
        for transient in [false, true] {
            let f = Fixture::new();
            if transient {
                f.script.lock().unwrap().deny_after_first_jobs = true;
            } else {
                f.sql("UPDATE grants SET action_selectors='[\"list_workflow_runs\",\"get_workflow_run\"]' WHERE grant_id='ci-poll'");
                assert_eq!(f.poll_checked(0), 0, "idle cycle needs no jobs authority");
                assert_eq!(f.watch().status, "active");
            }
            f.add(
                run(1, 1, f.now, "completed", Some("failure")),
                jobs(101, f.now),
                true,
            );
            let before = f.cursor();
            let result = f.poll(1);
            assert!(f.events().is_empty());
            assert!(f.markers().is_empty());
            if transient {
                assert_eq!(
                    result,
                    PollCycle::Inconclusive {
                        code: "credential_vault_locked".into()
                    }
                );
                assert_eq!(f.watch().status, "active");
                assert_eq!(f.watch().consecutive_vendor_failures, 0);
                assert_eq!(f.cursor(), before);
                f.script.lock().unwrap().deny_after_first_jobs = false;
                f.credentials
                    .set_success(HANDLE, b"ci-token".to_vec(), None, 1);
                assert_eq!(f.poll_checked(2), 102);
            } else {
                assert!(matches!(result, PollCycle::Suspended { .. }));
                assert_eq!(f.watch().consecutive_vendor_failures, 0);
            }
        }
    }

    #[test]
    fn bodies_headers_and_atomic_absent_only_cache_seed_follow_the_run_metadata() {
        for cached in [None, Some(202)] {
            let f = Fixture::new();
            if let Some(id) = cached {
                f.sql(&format!(
                    "INSERT INTO github_repo_id_cache(repo,repo_id,last_attempt_at_ms,resolved_at_ms) VALUES ('owner/repo',{id},1,2)"
                ));
            }
            f.sql(
                "UPDATE trigger_subscriptions SET project_id='project-ci',
                 project_source='entorhinal',other_projects='[\"project-two\"]'",
            );
            f.add(
                run(1, 2, f.now, "completed", Some("failure")),
                vec![job(5, f.now, Some("failure"))],
                true,
            );
            assert_eq!(f.poll_checked(0), 2);
            let cache = f.store.repo_id_cache("OWNER/Repo").unwrap().unwrap();
            assert_eq!(cache.repo_id, Some(cached.unwrap_or(101)));
            if cached.is_some() {
                assert_eq!(cache.last_attempt_at_ms, 1);
                assert_eq!(cache.resolved_at_ms, Some(2));
            } else {
                assert!(cache.last_attempt_at_ms >= f.now && cache.last_attempt_at_ms <= now_ms());
                assert_eq!(cache.resolved_at_ms, Some(cache.last_attempt_at_ms));
            }
            let markers = f.markers();
            for m in &markers {
                assert_eq!(m.headers.repo, "owner/repo");
                assert_eq!(m.headers.project.as_deref(), Some("project-ci"));
                assert_eq!(m.headers.other_projects, ["project-two"]);
                assert_eq!(m.headers.branch.as_deref(), Some("feature"));
                assert_eq!(m.headers.pr.as_deref(), Some("42"));
                assert_eq!(m.headers.conclusion.as_deref(), Some("failure"));
                assert_eq!(m.repo_id, 101);
            }
            let body: Value = serde_json::from_str(
                &markers
                    .iter()
                    .find(|m| m.event_name == crate::event_key::GITHUB_CI_JOB_FAILED)
                    .unwrap()
                    .body,
            )
            .unwrap();
            assert_eq!(
                body["run"],
                json!({"run_id":1,"run_attempt":2,"head_branch":"feature","pull_requests":[{"number":42}],"event":"pull_request","repository_id":101})
            );
        }
        for prs in [json!([]), json!([{"number":1},{"number":2}])] {
            let f = Fixture::new();
            let mut r = run(1, 1, f.now, "completed", Some("success"));
            r["pull_requests"] = prs;
            f.add(r, vec![], true);
            assert_eq!(f.poll_checked(0), 1);
            assert_eq!(f.markers()[0].headers.pr, None);
        }
        let f = Fixture::new();
        // Failing after inserting the marker and its seed must roll back both.
        f.sql("CREATE TRIGGER reject_ci_gap BEFORE INSERT ON trigger_events WHEN NEW.kind='gap' BEGIN SELECT RAISE(ABORT,'reject gap'); END");
        f.add(
            run(1, 1, f.now, "completed", Some("failure")),
            jobs(501, f.now),
            true,
        );
        assert!(matches!(f.poll(0), PollCycle::StoreFailed { .. }));
        assert!(f.events().is_empty());
        assert!(f.markers().is_empty());
        assert!(f.store.repo_id_cache("owner/repo").unwrap().is_none());
        assert_eq!(f.cursor(), json!({}));
    }

    #[test]
    fn relay_miss_observer_receives_new_run_and_job_inserts_only() {
        let f = Fixture::new();
        f.add(
            run(1, 2, f.now, "completed", Some("failure")),
            vec![
                job(5, f.now, Some("failure")),
                job(6, f.now, Some("success")),
            ],
            true,
        );
        let observer = Arc::new(RelayInsertRecorder::default());
        let mut poller = TestPoller::new(f.engine.clone());
        poller.relay_health = Some(observer.clone());
        assert_eq!(
            poller.poll_ci_runs_at(PRINCIPAL, &f.watch(), f.now),
            PollCycle::Completed {
                inserted: 3,
                duplicates: 0
            }
        );
        assert_eq!(
            *observer.0.lock().unwrap(),
            vec![f.now, f.now, f.now + 60_000]
        );
        assert!(matches!(
            poller.poll_ci_runs_at(PRINCIPAL, &f.watch(), f.now + 300_000),
            PollCycle::Completed { inserted: 0, .. }
        ));
        assert_eq!(observer.0.lock().unwrap().len(), 3);
    }

    fn assert_polled_run_relay_activity(conclusion: &str, expects_relay_activity: bool) {
        let f = Fixture::new();
        let run = run(1, 1, f.now, "completed", Some(conclusion));
        f.add(run.clone(), vec![], true);
        let observer = Arc::new(RelayInsertRecorder::default());
        let mut poller = TestPoller::new(f.engine.clone());
        poller.relay_health = Some(observer.clone());
        assert_eq!(
            poller.poll_ci_runs_at(PRINCIPAL, &f.watch(), f.now),
            PollCycle::Completed {
                inserted: 1,
                duplicates: 0
            }
        );
        assert_eq!(
            f.events(),
            vec![("ci_run".into(), run.clone(), f.now + 60_000)]
        );
        let markers = f.markers();
        assert_eq!(markers.len(), 1);
        assert_eq!(markers[0].event_name, RUN_EVENT);
        assert_eq!(
            serde_json::from_str::<Value>(&markers[0].body).unwrap(),
            run
        );
        assert_eq!(
            *observer.0.lock().unwrap(),
            if expects_relay_activity {
                vec![f.now + 60_000]
            } else {
                vec![]
            }
        );
    }

    #[test]
    fn startup_failure_runs_are_stored_without_relay_misses() {
        assert_polled_run_relay_activity("startup_failure", false);
    }

    #[test]
    fn a_skipped_job_becomes_no_event_and_no_relay_miss() {
        for attempt in [2, 1] {
            let f = Fixture::new();
            let run = run(1, attempt, f.now, "in_progress", None);
            f.add(run, vec![job(5, f.now, Some("skipped"))], true);
            let observer = Arc::new(RelayInsertRecorder::default());
            let mut poller = TestPoller::new(f.engine.clone());
            poller.relay_health = Some(observer.clone());
            assert_eq!(
                poller.poll_ci_runs_at(PRINCIPAL, &f.watch(), f.now),
                PollCycle::Completed {
                    inserted: 0,
                    duplicates: 0
                }
            );
            assert!(f.events().is_empty());
            assert!(f.markers().is_empty());
            assert!(observer.0.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn successful_runs_still_count_for_relay_misses() {
        assert_polled_run_relay_activity("success", true);
    }

    #[test]
    fn carried_over_jobs_are_dropped_without_relay_misses() {
        const TEST: &str =
            "poller::ci_runs::tests::carried_over_jobs_are_dropped_without_relay_misses";
        const CHILD: &str = "PLEXUS_CI_CARRIED_OVER_LEDGER_CHILD";
        // Isolate process-wide poll accounting counters from other test polls.
        if std::env::var_os(CHILD).is_none() {
            let output = crate::test_http::bounded::child_test_output(
                TEST,
                &[(CHILD, "1")],
                "CI carried-over ledger test child",
            );
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("1 passed"),
                "CI carried-over ledger child failed: {stdout} {}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let f = Fixture::new();
        let mut r = run(1, 2, f.now - 60_000, "in_progress", None);
        r["run_started_at"] = json!(iso8601::format_millis(f.now));
        let mut carried = job(5, f.now + 1_000, Some("success"));
        carried["started_at"] = json!(iso8601::format_millis(f.now - 1));
        f.add(r, vec![carried], true);
        // Only the attempt read has the current start; discovery is stale.
        f.script.lock().unwrap().discovery[0]["run_started_at"] =
            json!(iso8601::format_millis(f.now - 60_000));
        let observer = Arc::new(RelayInsertRecorder::default());
        let mut poller = TestPoller::new(f.engine.clone());
        poller.relay_health = Some(observer.clone());
        assert_eq!(
            poller.poll_ci_runs_at(PRINCIPAL, &f.watch(), f.now),
            PollCycle::Completed {
                inserted: 0,
                duplicates: 0
            },
            "carried-over jobs must not become events"
        );
        assert!(f.events().is_empty());
        assert!(f.markers().is_empty());
        assert!(observer.0.lock().unwrap().is_empty());
        assert_eq!(
            f.requests()
                .iter()
                .map(|request| request.action.as_str())
                .collect::<Vec<_>>(),
            vec![
                "list_workflow_runs",
                "list_workflow_runs",
                RUN_READ,
                JOBS_READ
            ],
            "carry-over detection must use the existing attempt read"
        );
        assert_eq!(
            crate::poller::poll_accounting_metrics(),
            json!({
                "itemsExamined": 1,
                "eventsInserted": 0,
                "identityViolations": 0,
                "droppedByReason": {
                    "olderThanWatermark": 0,
                    "initialBaseline": 0,
                    "unchangedObservation": 0,
                    "unchangedBoundaryReplay": 0,
                    "alreadyDelivered": 0,
                    "carriedOverJob": 1,
                    "skippedJob": 0,
                    "outsideWatchFiltered": 0,
                    "duplicateWithinPoll": 0
                },
                "lateRowsBySubscription": {},
                "credentialNeedsRepairByConnection": {}
            })
        );
    }

    #[test]
    fn carried_over_filter_keeps_jobs_started_at_or_after_the_attempt() {
        let f = Fixture::new();
        let mut carried = job(5, f.now - 1, Some("success"));
        carried["started_at"] = json!(iso8601::format_millis(f.now - 2));
        let mut after = job(6, f.now + 2_000, Some("failure"));
        after["started_at"] = json!(iso8601::format_millis(f.now + 1_000));
        let mut equal = job(7, f.now + 3_000, Some("success"));
        equal["started_at"] = json!(iso8601::format_millis(f.now));
        f.add(
            run(1, 2, f.now, "in_progress", None),
            vec![carried, after, equal],
            true,
        );
        let observer = Arc::new(RelayInsertRecorder::default());
        let mut poller = TestPoller::new(f.engine.clone());
        poller.relay_health = Some(observer.clone());
        assert_eq!(
            poller.poll_ci_runs_at(PRINCIPAL, &f.watch(), f.now),
            PollCycle::Completed {
                inserted: 2,
                duplicates: 0
            }
        );
        assert_eq!(
            f.events()
                .iter()
                .map(|(_, body, _)| body["id"].as_i64().unwrap())
                .collect::<Vec<_>>(),
            vec![6, 7]
        );
        assert_eq!(
            *observer.0.lock().unwrap(),
            vec![f.now + 2_000, f.now + 3_000]
        );
    }

    #[test]
    fn carried_over_jobs_fall_back_to_completed_at() {
        for started in [None, Some(json!("not-a-timestamp")), Some(json!(42))] {
            let f = Fixture::new();
            let mut carried = job(5, f.now - 1, Some("success"));
            let mut reran = job(6, f.now + 1, Some("failure"));
            if let Some(started) = started {
                carried["started_at"] = started.clone();
                reran["started_at"] = started;
            }
            f.add(
                run(1, 2, f.now, "in_progress", None),
                vec![carried, reran],
                true,
            );
            assert_eq!(f.poll_checked(0), 1);
            assert_eq!(f.events()[0].1["id"], 6);
        }
    }

    #[test]
    fn carried_over_filter_needs_a_parseable_attempt_start() {
        for started in [None, Some(json!("not-a-timestamp")), Some(json!(42))] {
            let f = Fixture::new();
            let mut r = run(1, 2, f.now, "in_progress", None);
            r.as_object_mut().unwrap().remove("run_started_at");
            if let Some(started) = started {
                r["run_started_at"] = started;
            }
            let mut uncertain = job(5, f.now - 1, Some("success"));
            uncertain["started_at"] = json!(iso8601::format_millis(f.now - 2));
            f.add(r, vec![uncertain], true);
            f.add(
                run(2, 2, f.now, "in_progress", None),
                vec![job(6, f.now - 1, Some("success"))],
                true,
            );
            assert_eq!(f.poll_checked(0), 1);
            assert_eq!(f.events()[0].1["id"], 5);
        }
    }

    #[test]
    fn carried_over_filter_leaves_attempt_one_unchanged() {
        let f = Fixture::new();
        let mut early = job(5, f.now - 1, Some("success"));
        early["started_at"] = json!(iso8601::format_millis(f.now - 2));
        f.add(
            run(1, 1, f.now, "in_progress", None),
            vec![early.clone()],
            true,
        );
        f.add(run(2, 2, f.now, "in_progress", None), vec![early], true);
        assert_eq!(f.poll_checked(0), 1);
        assert_eq!(f.events()[0].1["run"]["run_attempt"], 1);
    }

    #[test]
    fn carried_over_filter_preserves_missing_job_time_validation() {
        for invalid_time in [Value::Null, json!("not-a-timestamp")] {
            let f = Fixture::new();
            let r = run(1, 2, f.now, "in_progress", None);
            f.add(r.clone(), vec![job(5, f.now - 1, Some("success"))], true);
            assert_eq!(f.poll_checked(0), 0);
            let before = f.cursor();
            let mut malformed = job(6, f.now, Some("success"));
            malformed.as_object_mut().unwrap().remove("completed_at");
            if !invalid_time.is_null() {
                malformed["started_at"] = invalid_time.clone();
                malformed["completed_at"] = invalid_time;
            }
            f.add(r, vec![malformed], false);
            assert!(matches!(
                f.poll(1),
                PollCycle::VendorFailed { code } if code == RESPONSE_SHAPE_INVALID
            ));
            assert_eq!(f.cursor(), before);
            assert!(f.events().is_empty());
            assert!(f.markers().is_empty());
        }
    }

    /// Treat a local refusal or unknown CI read outcome as inconclusive. Keep
    /// the subscription active without advancing its cursor or increasing its
    /// consecutive vendor-failure count. These outcomes must not trigger the
    /// polling stop that requires operator recovery. After clearing each
    /// injected failure, the next poll inserts both fixture events.
    #[test]
    fn local_refusal_and_unknown_outcome_are_inconclusive_and_never_feed_the_breaker() {
        for (code, expected) in [
            ("local_not_sent", "transport_transient"),
            ("local_outcome_unknown", "outcome_unknown"),
        ] {
            for action in ["list_workflow_runs", RUN_READ, JOBS_READ] {
                let f = Fixture::new();
                f.add(
                    run(1, 1, f.now, "completed", Some("failure")),
                    vec![job(501, f.now, Some("failure"))],
                    true,
                );
                // Only the list decides about the whole poll; see the next test.
                if code == "local_outcome_unknown" && action != "list_workflow_runs" {
                    continue;
                }
                let (id, attempt) = if action == "list_workflow_runs" {
                    (0, 0)
                } else {
                    (1, 1)
                };
                f.fail(action, id, attempt, 1, code);
                let before = f.cursor();
                assert_eq!(
                    f.poll(0),
                    PollCycle::Inconclusive {
                        code: expected.into()
                    },
                    "{code} on {action}"
                );
                assert_eq!(
                    f.watch().consecutive_vendor_failures,
                    0,
                    "{code} on {action} must not count as the vendor's failure"
                );
                assert_eq!(f.watch().status, "active");
                assert_eq!(f.cursor(), before);
                assert!(f.events().is_empty());
                f.script.lock().unwrap().failures.clear();
                assert_eq!(f.poll_checked(1), 2, "{code} on {action}");
            }
        }
    }

    /// GitHub can answer 502 for one run's jobs for hours. The other runs are still reported, and
    /// this one follows once it can be read.
    #[test]
    fn a_run_that_github_cannot_read_holds_up_no_other() {
        for (action, page) in [(RUN_READ, 1), (JOBS_READ, 1), (JOBS_READ, 2)] {
            let f = Fixture::new();
            f.add(
                run(1, 1, f.now, "completed", Some("failure")),
                jobs(101, f.now),
                true,
            );
            f.add(
                run(2, 1, f.now, "completed", Some("failure")),
                vec![job(900, f.now, Some("failure"))],
                true,
            );
            f.fail(action, 1, 1, page, "local_outcome_unknown");
            for tick in 0..3 {
                // Run 2 with its job the first time, nothing new afterwards.
                let expected = if tick == 0 { 2 } else { 0 };
                assert_eq!(f.poll_checked(tick), expected, "{action} page {page}");
                assert!(!f.cursor()["open"]["1:1"].is_null());
                assert!(f.gaps().is_empty());
            }
            f.script.lock().unwrap().failures.clear();
            assert_eq!(f.poll_checked(3), 102, "{action} page {page}");
            assert!(f.cursor()["open"]["1:1"].is_null());
        }
    }

    /// Suspend a subscription with an unreadable cursor before any vendor read
    /// and reserve no requests for it. CI subscriptions share a request limit
    /// over the preceding hour, and reservations never receive refunds.
    /// Reserving for a subscription that cannot poll would reduce the allowance
    /// available to other subscriptions.
    #[test]
    fn a_watch_refused_before_reading_reserves_no_quota() {
        let f = Fixture::new();
        f.set_cursor(json!({"unexpected": true}));
        assert_eq!(
            f.poll(0),
            PollCycle::Suspended {
                reason: "cursor_state_unusable".into()
            }
        );
        let reserved: i64 = f
            .conn()
            .query_row(
                "SELECT COALESCE(SUM(requests), 0) FROM github_actions_quota",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(reserved, 0, "a suspended watch spent shared CI quota");
        assert!(f.requests().is_empty());
    }

    /// Account for each rejected attempt or completed run/job as an inserted
    /// event or a dropped item. One attempt completed before watch creation; one
    /// run and one job predate retention; one job produces a new event.
    ///
    /// Run only this test in a child process because the counters accumulate
    /// across the process lifetime. Other tests must not affect these counts.
    #[test]
    fn a_ci_cycle_balances_the_poll_ledger() {
        const TEST: &str = "poller::ci_runs::tests::a_ci_cycle_balances_the_poll_ledger";
        const CHILD: &str = "PLEXUS_CI_LEDGER_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = crate::test_http::bounded::child_test_output(
                TEST,
                &[(CHILD, "1")],
                "CI ledger test child",
            );
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("1 passed"),
                "CI ledger child failed: {stdout} {}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let f = Fixture::new();
        f.set_created_at(f.now - AGE_FLOOR_MS - 2);
        let mut r = run(1, 1, f.now, "completed", Some("failure"));
        r["updated_at"] = json!(iso8601::format_millis(f.now - AGE_FLOOR_MS - 1));
        f.add(
            r,
            vec![
                job(1, f.now - AGE_FLOOR_MS - 1, Some("failure")),
                job(2, f.now, Some("failure")),
            ],
            true,
        );
        assert_eq!(f.poll_checked(0), 1);
        let fresh = Fixture::new();
        fresh.set_created_at(fresh.now);
        fresh.add(
            run(2, 1, fresh.now - 61_000, "completed", Some("failure")),
            jobs(1, fresh.now - 1_000),
            true,
        );
        assert_eq!(fresh.poll_checked(0), 0);
        assert_eq!(
            crate::poller::poll_accounting_metrics(),
            json!({
                "itemsExamined": 3,
                "eventsInserted": 1,
                "identityViolations": 0,
                "droppedByReason": {
                    "olderThanWatermark": 2,
                    "initialBaseline": 0,
                    "unchangedObservation": 0,
                    "unchangedBoundaryReplay": 0,
                    "alreadyDelivered": 0,
                    "carriedOverJob": 0,
                    "skippedJob": 0,
                    "outsideWatchFiltered": 0,
                    "duplicateWithinPoll": 0
                },
                "lateRowsBySubscription": {},
                "credentialNeedsRepairByConnection": {}
            })
        );
    }
}
