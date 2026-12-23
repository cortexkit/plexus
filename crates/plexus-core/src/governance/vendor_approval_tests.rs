//! The consent basis governance hands the transport, and the dispatch audit
//! detail for a vendor's in-call approval request. Only an approved card for
//! these exact arguments or a live allow rule counts as consent; a call
//! allowed by policy alone does not.

use super::*;
use crate::credentials::ResolvedCredential;
use crate::transport::{DispatchConsent, Transport, TransportRequest, VendorApprovalEvent};

fn admin(engine: &Engine) {
    engine
        .store()
        .insert_grant(&GrantInput {
            grant_id: "admin".into(),
            principal: "direct".into(),
            connection_id: "connection".into(),
            grantee_principal: "operator".into(),
            risk_ceiling: "write".into(),
            action_selectors: vec!["write_item".into()],
            authority_kind: "connection_admin".into(),
            expires_at: None,
        })
        .unwrap();
}

fn allow_rule(engine: &Engine) -> String {
    add(
        engine,
        RuleHolder::Module,
        RuleEffect::Allow,
        RuleTarget::Action,
    )
}

fn sent_consent(engine: &Engine) -> Vec<DispatchConsent> {
    engine
        .transport()
        .requests()
        .iter()
        .map(|request| request.consent)
        .collect()
}

#[test]
fn only_an_approved_card_or_a_live_allow_rule_is_consent() {
    // Policy allow and no rule: the person never saw this call.
    let engine = fixture(false, "allow");
    let reservation = engine.authorize(call(&[])).unwrap();
    assert_eq!(reservation.consent, DispatchConsent::None);
    engine.dispatch_checked(&reservation);
    assert_eq!(sent_consent(&engine), [DispatchConsent::None]);

    // The same call once an "Always allow" rule covers it.
    allow_rule(&engine);
    let reservation = engine.authorize(call(&[])).unwrap();
    assert_eq!(reservation.consent, DispatchConsent::AllowRule);
    engine.dispatch_checked(&reservation);
    assert_eq!(
        sent_consent(&engine),
        [DispatchConsent::None, DispatchConsent::AllowRule]
    );

    // Ask first: a card is filed, and approving it dispatches with consent.
    let engine = fixture(false, "ask_first");
    admin(&engine);
    let id = held(&engine, call(&[]));
    assert!(engine.transport().requests().is_empty());
    let outcome = engine.approve_request("direct", &id, "operator").unwrap();
    assert_eq!(outcome.transmission, TransmissionState::Sent);
    assert_eq!(sent_consent(&engine), [DispatchConsent::ApprovedCard]);

    // Ask first, after the person chose "Always allow": no card, and the rule
    // is the consent.
    allow_rule(&engine);
    let reservation = engine.authorize(call(&[])).unwrap();
    assert_eq!(reservation.consent, DispatchConsent::AllowRule);
}

#[test]
fn a_rule_revoked_before_authorization_is_not_consent() {
    let engine = fixture(false, "allow");
    let rule = allow_rule(&engine);
    engine.store().revoke_target_rule("direct", &rule).unwrap();
    let reservation = engine.authorize(call(&[])).unwrap();
    assert_eq!(reservation.consent, DispatchConsent::None);
}

/// Stands in for a transport the vendor challenged mid-call: it reports the
/// given event through the request and completes the call.
struct Challenged(Option<VendorApprovalEvent>);

impl Transport for Challenged {
    fn dispatch(&self, request: TransportRequest, _: &ResolvedCredential) -> TransportResponse {
        if let Some(event) = self.0 {
            request.vendor_approval.record(event);
        }
        TransportResponse::success(json!({"id":"sent"}))
    }
}

fn dispatch_summary(event: Option<VendorApprovalEvent>, with_rule: bool) -> String {
    let fixture = fixture(false, "allow");
    if with_rule {
        allow_rule(&fixture);
    }
    let engine = GovernanceEngine::new(
        fixture.store().clone(),
        fixture.credential_source().clone(),
        Arc::new(Challenged(event)),
    );
    let reservation = engine.authorize(call(&[])).unwrap();
    engine.dispatch_checked(&reservation);
    fixture.store().sql_for_test(|conn| {
        conn.query_row(
            "SELECT args_redaction_summary FROM audit_journal WHERE reason_code='dispatched'",
            [],
            |row| row.get(0),
        )
    })
}

#[test]
fn dispatch_audit_records_a_vendor_approval_answer_without_its_text() {
    let answered = dispatch_summary(Some(VendorApprovalEvent::Answered), true);
    assert!(
        answered.ends_with(" vendor_approval:answered consent:allow_rule"),
        "{answered}"
    );
    let refused = dispatch_summary(Some(VendorApprovalEvent::Refused), false);
    assert!(
        refused.ends_with(" vendor_approval:refused consent:none"),
        "{refused}"
    );
    let open = dispatch_summary(Some(VendorApprovalEvent::NeedsConsent), false);
    assert!(
        open.ends_with(" vendor_approval:needs_consent consent:none"),
        "{open}"
    );
    let unasked = dispatch_summary(None, true);
    assert!(!unasked.contains("vendor_approval"), "{unasked}");
    assert!(unasked.starts_with("args_hash:"), "{unasked}");
}
