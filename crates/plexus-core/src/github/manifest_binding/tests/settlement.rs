use super::*;
use std::sync::Arc;

fn capture_logs(run: impl FnOnce()) -> String {
    #[derive(Clone, Default)]
    struct Log(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Log {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(data);
            Ok(data.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, run);
    let output = log.0.lock().unwrap().clone();
    String::from_utf8(output).unwrap()
}

fn save_awaiting(f: &Fixture, mut record: BindingRecord) {
    record.state = "awaiting_active".into();
    assert!(f.store.save_github_manifest_binding(&record, None).unwrap());
}

#[test]
fn identity_mismatch_retries_once_at_the_next_discovery_interval() {
    let mut f = Fixture::new();
    f.repositories(&[REPO, "octo-owner/second"]);
    f.vault.refuse_agent(&handle(), "refusal.identity_mismatch");
    let next_discovery = NOW + 900_000;

    f.discover();
    assert_eq!(f.vault.proposals(), 1);
    for pass in 1..180 {
        f.pass().follow_ready(NOW + pass * 5_000).unwrap();
    }
    f.pass().discover(next_discovery - 1).unwrap();
    assert_eq!(f.vault.proposals(), 1, "even an early discovery must wait");

    f.pass().discover(next_discovery).unwrap();
    assert_eq!(
        f.vault.proposals(),
        2,
        "retry once, not once per repository"
    );
    f.pass().discover(next_discovery + 5_000).unwrap();
    assert_eq!(f.vault.proposals(), 2);
}

#[test]
fn identity_mismatch_retry_logs_no_second_error() {
    let mut f = Fixture::new();
    f.vault.refuse_agent(&handle(), "refusal.identity_mismatch");

    let logs = capture_logs(|| {
        f.discover();
        f.pass().discover(NOW + 900_000).unwrap();
        f.pass().discover(NOW + 1_800_000).unwrap();
    });
    assert_eq!(f.vault.proposals(), 3);
    let message = format!("manifest binding stopped for {SLUG}: identity_mismatch");
    let stops: Vec<_> = logs
        .lines()
        .filter(|line| line.contains(&message))
        .collect();
    assert_eq!(stops.len(), 1, "{logs}");
    assert!(stops[0].contains("ERROR"), "{logs}");
}

#[test]
fn identity_mismatch_recovery_files_the_card_and_logs_the_clear() {
    let mut f = Fixture::new();
    *f.vault.reply.lock().unwrap() = sample("refusal.identity_mismatch");

    let logs = capture_logs(|| {
        f.discover();
        *f.vault.reply.lock().unwrap() = sample("propose.reply");
        f.pass().discover(NOW + 900_000).unwrap();
        assert_eq!(f.cards.filed.get(), 1);
        assert!(f.record().card_id.is_some());

        *f.vault.reply.lock().unwrap() = sample("refusal.identity_mismatch");
        f.pass().discover(NOW + 905_000).unwrap();
    });
    let stopped = format!("manifest binding stopped for {SLUG}: identity_mismatch");
    let cleared = format!("manifest binding stop cleared for {SLUG}");
    let levels: Vec<_> = logs
        .lines()
        .filter_map(|line| {
            if line.contains(&stopped) && line.contains("ERROR") {
                Some("ERROR")
            } else if line.contains(&cleared) && line.contains("INFO") {
                Some("INFO")
            } else {
                None
            }
        })
        .collect();
    assert_eq!(levels, ["ERROR", "INFO", "ERROR"], "{logs}");
}

#[test]
fn regression_approval_read_once_even_after_worker_restart() {
    let mut f = Fixture::new();
    save_awaiting(&f, f.seed_waiting(&handle(), REPO, 0));
    f.cards.state.set(CardState::Approved);
    f.pass().follow_ready(NOW).unwrap();
    assert_eq!(f.cards.checked.borrow().len(), 1);

    f.progress = Progress::default();
    f.cards.read_error.set(Some("elicitation_not_found"));
    for pass in 1..=6 {
        f.pass().follow_ready(NOW + pass * 5_000).unwrap();
    }
    assert_eq!(
        f.cards.checked.borrow().len(),
        1,
        "approved card was re-read"
    );
    assert_eq!(f.record().state, "awaiting_active");
    assert!(f.cards.actions.borrow().is_empty());
}

#[test]
fn regression_missing_own_card_expires_and_warns_once() {
    let mut f = Fixture::new();
    save_awaiting(&f, f.seed_waiting(&handle(), REPO, 0));
    let card = f.record().card_id.unwrap();
    f.cards.read_error.set(Some("elicitation_not_found"));
    let logs = capture_logs(|| {
        for pass in 0..6 {
            f.pass().follow_ready(NOW + pass * 5_000).unwrap();
        }
    });
    assert_eq!(f.record().state, "expired");
    assert_eq!(f.cards.checked.borrow().as_slice(), [card.as_str()]);
    let warnings: Vec<_> = logs
        .lines()
        .filter(|l| l.contains("elicitation_not_found"))
        .collect();
    assert_eq!(warnings.len(), 1, "{logs}");
    for field in ["WARN", &card, AGENT, REPO] {
        assert!(warnings[0].contains(field), "{logs}");
    }
    assert_eq!(
        f.store
            .list_audit("reserved:plexus")
            .unwrap()
            .iter()
            .filter(|a| a.reason_code == "github_manifest_expired")
            .count(),
        1
    );
}

#[test]
fn regression_live_legacy_row_closes_without_calling_the_missing_card() {
    const REPOSITORY: &str = "cortexkit/cortexkit-account-archive";
    const HANDLE: &str = "ckcred-alfonso";
    const CARD: &str = "el_2626";

    let mut f = Fixture::new();
    let mut live = handle();
    live.app_handle_id = HANDLE.into();
    live.agent_id = "agent_6666666666666666".into();
    live.credential_reference = format!("github_app:{HANDLE}");
    live.connection_id = "live-handle-connection".into();
    f.store
        .insert_connection(
            "direct",
            &live.connection_id,
            "github_rest",
            "active",
            &json!({}),
        )
        .unwrap();
    f.store.put_github_handle(&live).unwrap();
    let mut record = f.seed_waiting_on(&live, REPOSITORY, 35, 0);
    f.cards
        .statements
        .borrow_mut()
        .insert(record.statement_b64url.clone().unwrap(), CARD.into());
    record.card_id = Some(CARD.into());
    save_awaiting(&f, record);
    assert_eq!(f.record().manifest_version, Some(36));
    f.cards.read_error.set(Some("elicitation_not_found"));
    f.store.set_github_policy_apply(true).unwrap();
    let generation = f.store.bind_github_repo(REPOSITORY, HANDLE).unwrap();

    let logs = capture_logs(|| {
        f.pass().follow_ready(NOW).unwrap();
        f.pass().follow_ready(NOW + 5_000).unwrap();
    });
    assert_eq!(f.record().state, "bound");
    assert_eq!(f.record().card_id.as_deref(), Some(CARD));
    assert!(f.cards.checked.borrow().is_empty());
    assert!(f.cards.actions.borrow().is_empty());
    assert!(f.vault.calls.lock().unwrap().is_empty());
    assert_eq!(
        f.store.github_repo_binding_generation().unwrap(),
        generation
    );
    let closures: Vec<_> = logs
        .lines()
        .filter(|l| l.contains("policy already bound"))
        .collect();
    assert_eq!(closures.len(), 1, "{logs}");
    for field in ["INFO", CARD, REPOSITORY] {
        assert!(closures[0].contains(field), "{logs}");
    }
}

#[test]
fn regression_policy_waits_without_reading_an_approved_card_or_binding() {
    let mut f = Fixture::new();
    f.store.set_github_policy_apply(true).unwrap();
    save_awaiting(&f, f.seed_waiting(&handle(), REPO, 0));
    f.cards.state.set(CardState::Approved);
    f.pass().follow_ready(NOW).unwrap();
    assert_eq!(f.cards.checked.borrow().len(), 1);

    *f.vault.status.lock().unwrap() = sample("active_status.ready");
    for pass in 1..=6 {
        f.pass().follow_ready(NOW + pass * 5_000).unwrap();
    }
    assert!(f.vault.calls.lock().unwrap().is_empty());
    assert!(!f.bound());
    assert_eq!(f.record().state, "awaiting_active");
    assert_eq!(
        f.cards.checked.borrow().len(),
        1,
        "policy wait read the card"
    );

    let other = f.add_earlier_handle();
    f.store
        .bind_github_repo(REPO, &other.app_handle_id)
        .unwrap();
    f.pass().follow_ready(NOW + 35_000).unwrap();
    assert_eq!(f.record().state, "awaiting_active");
    assert_eq!(f.cards.checked.borrow().len(), 1);
}

#[test]
fn regression_legacy_binding_follows_the_approved_commitment_without_a_watch() {
    let mut f = Fixture::new();
    f.discover();
    assert_eq!(f.record().state, "pending");
    f.cards.state.set(CardState::Approved);
    let mut wrong_hash = sample("active_status.ready");
    wrong_hash["result"]["manifest_sha256"] = json!("0".repeat(64));
    *f.vault.status.lock().unwrap() = wrong_hash;
    f.discover();
    assert!(!f.bound());

    *f.vault.status.lock().unwrap() = sample("active_status.ready");
    f.pass().follow_ready(NOW + 5_000).unwrap();
    assert!(f.bound(), "the exact approved manifest is now active");
    assert_eq!(f.record().state, "bound");
    assert_eq!(f.cards.checked.borrow().len(), 1);
}

#[test]
fn transient_card_reads_back_off_then_recover_without_a_second_notice() {
    let mut f = Fixture::new();
    f.discover();
    let card = f.record().card_id.unwrap();
    f.cards
        .read_error
        .set(Some("consent_route_outcome_unknown"));
    let logs = capture_logs(|| {
        f.notice();
        let mut last_attempt = NOW;
        for (index, delay) in [30_000, 60_000, 120_000, 240_000, 480_000, 600_000, 600_000]
            .into_iter()
            .enumerate()
        {
            f.pass().follow_ready(last_attempt + delay - 1).unwrap();
            assert_eq!(f.cards.checked.borrow().len(), index + 1);
            last_attempt += delay;
            f.pass().follow_ready(last_attempt).unwrap();
            assert_eq!(f.cards.checked.borrow().len(), index + 2);
        }
        f.cards.read_error.set(None);
        f.cards.state.set(CardState::Approved);
        *f.vault.status.lock().unwrap() = sample("active_status.ready");
        f.pass().follow_ready(last_attempt + 600_000).unwrap();
        f.pass().follow_ready(last_attempt + 605_000).unwrap();
    });
    assert_eq!(f.record().state, "bound");
    assert_eq!(f.cards.checked.borrow().len(), 9);
    for (level, message) in [
        ("WARN", "retrying with backoff"),
        ("INFO", "card read recovered"),
    ] {
        let entries: Vec<_> = logs.lines().filter(|line| line.contains(message)).collect();
        assert_eq!(entries.len(), 1, "{logs}");
        assert!(
            entries[0].contains(level) && entries[0].contains(&card),
            "{logs}"
        );
    }
}

#[test]
fn invalid_card_reply_settles_without_reading_or_filing_again() {
    let mut f = Fixture::new();
    f.discover();
    f.cards
        .read_error
        .set(Some("manifest_binding_card_reply_invalid"));
    f.notice();
    f.discover();
    f.pass().follow_ready(NOW + 30_000).unwrap();
    assert_eq!(f.record().state, "terminal");
    assert_eq!(f.cards.checked.borrow().len(), 1);
    assert_eq!(f.cards.attempts.get(), 1);
    assert!(!f.bound());
    assert_eq!(
        f.store
            .list_audit("reserved:plexus")
            .unwrap()
            .iter()
            .filter(|a| a.reason_code == "manifest_binding_card_reply_invalid")
            .count(),
        1
    );
}

#[test]
fn filing_backs_off_and_retries_the_same_card_after_a_lost_reply() {
    let mut f = Fixture::new();
    f.cards.lose_reply.set(true);
    f.discover();
    for pass in 1..6 {
        f.pass().discover(NOW + pass * 5_000).unwrap();
    }
    assert_eq!(f.cards.attempts.get(), 1);
    assert!(f.record().card_id.is_none());
    f.pass().discover(NOW + 30_000).unwrap();
    assert_eq!(f.cards.attempts.get(), 2);
    assert_eq!(f.cards.filed.get(), 1);
    assert_eq!(f.record().card_id.as_deref(), Some("card-1"));
}

#[test]
fn missing_card_on_withdrawal_settles_without_refiling() {
    let mut f = Fixture::new();
    let old = f.seed_waiting(&handle(), REPO, 0);
    let mut unrelated = notice_for(&old);
    unrelated["manifest_sha256"] = json!("a".repeat(64));
    f.cards.withdraw_error.set(Some("elicitation_not_found"));
    f.pass().notice(unrelated.clone(), NOW).unwrap();
    f.pass().notice(unrelated, NOW + 5_000).unwrap();
    f.discover();
    assert_eq!(f.record().state, "expired");
    assert_eq!(f.cards.checked.borrow().len(), 1);
    assert_eq!(f.cards.actions.borrow().len(), 1);
    assert_eq!(f.cards.attempts.get(), 0);
}
