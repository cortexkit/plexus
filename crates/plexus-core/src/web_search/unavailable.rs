//! What a Fonso reads when no provider could serve a search: a sentence for
//! each reason that the person can do something about, from fixed words of our
//! own. A provider's own text never gets here.

use super::{providers, ProviderSkip, SkipReason, WebSearchRefusal};

/// For the reasons that nobody can act on and that left no line in the log.
pub(super) const NOBODY_CAN_TAKE_IT: &str =
    "No connected web search provider can take this search now.";

/// Whether the person can do something about this reason.
pub(super) fn person_can_act(reason: SkipReason) -> bool {
    matches!(
        reason,
        SkipReason::Quota | SkipReason::Allowance | SkipReason::SpendLimit | SkipReason::Credential
    )
}

/// The refusal of a search that ends at the limit of one provider's key. When the person can do
/// something about another provider, too, such as replace its refused key, raising the limit isn't
/// the only way on, and the Fonso hears about both.
pub(super) fn beside_a_key_without_room(
    refusal: WebSearchRefusal,
    provider: &str,
    skipped: &[ProviderSkip],
    causes: &[ProviderSkip],
) -> WebSearchRefusal {
    let mut providers: Vec<ProviderSkip> = skipped
        .iter()
        .filter(|skip| skip.provider != provider)
        .cloned()
        .collect();
    let has_another_way_on = providers
        .iter()
        .map(|skip| reason_of(skip, causes))
        .any(|reason| person_can_act(reason) && reason != SkipReason::SpendLimit);
    if !has_another_way_on {
        return refusal;
    }
    providers.push(ProviderSkip {
        provider: provider.to_owned(),
        reason: SkipReason::SpendLimit,
    });
    WebSearchRefusal::StillPaused {
        providers,
        causes: causes.to_vec(),
    }
}

/// Why a provider was skipped, or for a paused one why it is paused, if that is known.
fn reason_of(skip: &ProviderSkip, causes: &[ProviderSkip]) -> SkipReason {
    causes
        .iter()
        .find(|cause| skip.reason == SkipReason::Cooldown && cause.provider == skip.provider)
        .map_or(skip.reason, |cause| cause.reason)
}

/// Whether the log says more about this reason.
fn is_logged(reason: SkipReason) -> bool {
    matches!(
        reason,
        SkipReason::Unavailable
            | SkipReason::Throttled
            | SkipReason::Ambiguous
            | SkipReason::Quarantined
            | SkipReason::ConnectionUnusable
    )
}

/// The refusal's message. `causes` says why providers are paused that were
/// skipped with the reason `cooldown`, as far as that is known.
pub(super) fn text(skipped: &[ProviderSkip], causes: &[ProviderSkip]) -> String {
    // A provider that isn't connected here is skipped as not granted. Nobody
    // asked for it, so naming it would only confuse.
    let reasons: Vec<(&str, SkipReason)> = skipped
        .iter()
        .filter(|skip| skip.reason != SkipReason::NotGranted)
        .map(|skip| {
            let reason = reason_of(skip, causes);
            let title = providers::provider_named(&skip.provider)
                .map_or(skip.provider.as_str(), |provider| provider.title);
            (title, reason)
        })
        .collect();
    if !reasons.iter().any(|(_, reason)| person_can_act(*reason)) {
        return if reasons.iter().any(|(_, reason)| is_logged(*reason)) {
            crate::transport::OPERATOR_DIAGNOSTIC_MESSAGE.into()
        } else {
            NOBODY_CAN_TAKE_IT.into()
        };
    }
    let mut lines: Vec<String> = reasons
        .iter()
        .map(|(title, reason)| line(title, *reason))
        .collect();
    if reasons.iter().all(|(_, reason)| person_can_act(*reason)) {
        lines.push("Searching again fails the same way until then.".into());
    }
    lines.join("\n")
}

fn line(title: &str, reason: SkipReason) -> String {
    match reason {
        SkipReason::Quota => format!(
            "{title} has no credit left, or its plan is used up. The person can add credit there."
        ),
        SkipReason::Allowance => format!(
            "The monthly limit that the person set for {title} is reached. It starts again on the \
             1st; the person can change it in Alfonso under 'Sign-ins & keys'."
        ),
        SkipReason::SpendLimit => format!(
            "The spending limit that the person set for the {title} key is reached. The person can \
             change it in Alfonso."
        ),
        SkipReason::Credential => format!(
            "{title} refused the key. The person can replace it in Alfonso under 'Sign-ins & keys'."
        ),
        _ => format!("{title} can't take this search now."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn skips(names: &[(&str, SkipReason)]) -> Vec<ProviderSkip> {
        names
            .iter()
            .map(|(name, reason)| ProviderSkip {
                provider: name.to_string(),
                reason: *reason,
            })
            .collect()
    }

    #[test]
    fn each_reason_that_a_person_can_act_on_has_its_sentence() {
        for (reason, expected) in [
            (
                SkipReason::Quota,
                "Tavily has no credit left, or its plan is used up. The person can add credit \
                 there.\nSearching again fails the same way until then.",
            ),
            (
                SkipReason::Allowance,
                "The monthly limit that the person set for Tavily is reached. It starts again on \
                 the 1st; the person can change it in Alfonso under 'Sign-ins & keys'.\nSearching \
                 again fails the same way until then.",
            ),
            (
                SkipReason::SpendLimit,
                "The spending limit that the person set for the Tavily key is reached. The person \
                 can change it in Alfonso.\nSearching again fails the same way until then.",
            ),
            (
                SkipReason::Credential,
                "Tavily refused the key. The person can replace it in Alfonso under 'Sign-ins & \
                 keys'.\nSearching again fails the same way until then.",
            ),
        ] {
            assert_eq!(text(&skips(&[("tavily", reason)]), &[]), expected);
            // The same while the provider is paused for it.
            assert_eq!(
                text(
                    &skips(&[("tavily", SkipReason::Cooldown)]),
                    &skips(&[("tavily", reason)])
                ),
                expected
            );
        }
    }

    /// The next search doesn't ask a provider whose key was just refused.
    #[test]
    fn a_limit_is_named_beside_what_the_person_can_repair() {
        let limit = || WebSearchRefusal::SpendLimitReached { detail: None };
        let end = |reason, causes: &[ProviderSkip]| {
            let skipped = skips(&[("tavily", reason), ("exa", SkipReason::SpendLimit)]);
            beside_a_key_without_room(limit(), "exa", &skipped, causes)
        };
        let paused = skips(&[("tavily", SkipReason::Credential)]);
        for refusal in [
            end(SkipReason::Credential, &[]),
            end(SkipReason::Cooldown, &paused),
        ] {
            let wire = refusal.to_wire();
            let message = wire["error"]["message"].as_str().unwrap();
            assert!(message.starts_with("Tavily refused the key."), "{message}");
            assert_eq!(message.matches("for the Exa key is reached").count(), 1);
        }
        for reason in [
            SkipReason::Unavailable,
            SkipReason::NotGranted,
            SkipReason::SpendLimit,
        ] {
            assert_eq!(end(reason, &[]), limit());
        }
    }

    /// Every provider that isn't connected is in the list as not granted.
    #[test]
    fn several_providers_get_a_line_each_and_unconnected_ones_none() {
        assert_eq!(
            text(
                &skips(&[
                    ("exa", SkipReason::Quota),
                    ("brave", SkipReason::NotGranted),
                    ("zai", SkipReason::Throttled),
                ]),
                &[]
            ),
            "Exa has no credit left, or its plan is used up. The person can add credit there.\n\
             Z.AI can't take this search now."
        );
    }

    #[test]
    fn only_a_reason_with_a_log_line_sends_anybody_to_the_log() {
        for (reason, logged) in [
            (SkipReason::Unavailable, true),
            (SkipReason::Throttled, true),
            (SkipReason::Ambiguous, true),
            (SkipReason::Quarantined, true),
            (SkipReason::ConnectionUnusable, true),
            (SkipReason::Policy, false),
            (SkipReason::Cooldown, false),
            (SkipReason::Capability, false),
            (SkipReason::Deadline, false),
            (SkipReason::RateLimited, false),
        ] {
            let text = text(&skips(&[("exa", reason)]), &[]);
            assert_eq!(
                text.contains("ck module logs"),
                logged,
                "{reason:?}: {text}"
            );
            if !logged {
                assert_eq!(text, NOBODY_CAN_TAKE_IT);
            }
        }
    }
}
