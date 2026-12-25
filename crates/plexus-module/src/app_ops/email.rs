//! Account-bound form of `rules.add`.

use super::*;
use plexus_core::email::Recipients;
use plexus_core::storage::email_rules::{ReviewedAccount, SaveEmailRulesError};
use std::collections::BTreeSet;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Add {
    holder: Holder,
    effect: EmailEffect,
    email: Scope,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Scope {
    accounts: Vec<ReviewedAccount>,
    recipients: Recipients,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum EmailEffect {
    Allow,
    Block,
}

/// An email rule that could be saved now.
pub(super) struct CheckedEmail {
    pub accounts: Vec<ReviewedAccount>,
    pub agent_id: String,
    pub recipients: Recipients,
    effect: RuleEffect,
    computer: String,
}

fn invalid_field(field: &str) -> ErrorBody {
    invalid("invalid email rule request").with_detail(json!({"field":field}))
}

pub(super) fn save_failure(error: SaveEmailRulesError) -> ErrorBody {
    match error {
        SaveEmailRulesError::ScopeChanged(entries) => ErrorBody::new(
            "email_scope_changed",
            "The reviewed sign-ins changed. Review the current accounts and try again.",
        )
        .with_detail(json!({"entries": entries})),
        SaveEmailRulesError::ActionUnavailable => action_unavailable(),
        SaveEmailRulesError::StoppedByDeny(deny) => stopped_by_deny(&deny),
    }
}

impl Request {
    /// Everything that is looked at before the person verifies that it's them, or signs.
    pub(super) async fn check_email_rule(
        &self,
        state: &ModuleState,
        value: Value,
    ) -> Result<CheckedEmail, ErrorBody> {
        for field in ["connection_id", "action", "target"] {
            if value.get(field).is_some() {
                return Err(invalid_field(field));
            }
        }
        if value.pointer("/email/recipients/kind") == Some(&json!("anyone"))
            && value.pointer("/email/recipients/value").is_some()
        {
            return Err(invalid_field("email.recipients.value"));
        }
        let Add {
            holder,
            effect,
            email: Scope {
                accounts,
                recipients,
            },
        } = decode(value)?;
        let Holder::Agent { agent_id } = holder else {
            return Err(invalid_field("holder"));
        };
        if agent_id.trim().is_empty() || !operator_confirmation::valid_summary(&agent_id) {
            return Err(invalid_field("holder.agent_id"));
        }
        let distinct = accounts
            .iter()
            .map(|account| &account.connection_id)
            .collect::<BTreeSet<_>>();
        if !(1..=16).contains(&accounts.len())
            || distinct.len() != accounts.len()
            || accounts.iter().any(|a| {
                a.connection_id.is_empty() || a.credential_id.is_empty() || a.account_id.is_empty()
            })
        {
            return Err(invalid_field("email.accounts"));
        }
        for account in &accounts {
            if TargetKind::Email.normalize(&account.address).is_none() {
                return Err(ErrorBody::new(
                    "invalid_target_value",
                    "That address cannot be parsed",
                )
                .with_detail(json!({"field":"email.accounts.address"})));
            }
        }
        let recipients = recipients.normalized().map_err(|error| {
            match error {
                RuleValueError::InvalidValue => ErrorBody::new(
                    "invalid_target_value",
                    "that target value cannot be used with this scope",
                ),
                RuleValueError::PublicMailDomain => ErrorBody::new(
                    "public_mail_domain",
                    "a domain rule cannot cover a public mail domain",
                ),
            }
            .with_detail(json!({"field":"email.recipients.value"}))
        })?;
        let computer = crate::permissions::email_computer(state)?.to_owned();
        let effect = if matches!(effect, EmailEffect::Allow) {
            let credentials = Arc::clone(state.runtime.credential_source());
            let reviewed = accounts.clone();
            let (agent, to) = (agent_id.clone(), recipients.clone());
            self.store_work(state.store(), move |store| {
                let sign_ins = credentials.email_sign_ins().map_err(vault_failure)?;
                store
                    .check_email_permission(OPERATOR_OWNER, &reviewed, &sign_ins, &agent, &to)
                    .map_err(|error| store_failure(&error))?
                    .map_err(save_failure)
            })
            .await?;
            RuleEffect::Allow
        } else {
            RuleEffect::Deny
        };
        Ok(CheckedEmail {
            accounts,
            agent_id,
            recipients,
            effect,
            computer,
        })
    }

    pub(super) async fn add_email_rule(
        &self,
        state: &Arc<ModuleState>,
        value: Value,
        signed: Option<Vec<u8>>,
    ) -> Result<Value, ErrorBody> {
        let checked = self.check_email_rule(state, value).await?;
        if let Some(container) = signed {
            return self.add_signed_email(state, checked, container).await;
        }
        let CheckedEmail {
            accounts,
            agent_id,
            recipients,
            effect,
            computer,
        } = checked;
        let fleet = catalog_consumer::EntorhinalFleet(
            state.runtime.catalog_consumer_connection_file.as_deref(),
        );
        let labels = catalog_consumer::card_fleet_labels(&fleet, &[agent_id.as_str()]).await;
        if effect == RuleEffect::Allow {
            let holder = RuleHolder::Agent(agent_id.clone())
                .local_label(labels.get(&agent_id).map(String::as_str))
                .expect("an email rule holder is local");
            let from = if accounts.len() == 1 {
                accounts[0].address.clone()
            } else {
                format!("{} reviewed accounts", accounts.len())
            };
            let summary = format!(
                "Let {holder} send email from {from} to {} without asking",
                recipients.label()
            );
            if !self
                .confirm(Method::AddRule, &accounts[0].connection_id, &[], &summary)
                .await?
            {
                return Ok(json!({"outcome":"declined"}));
            }
        }
        self.save_email_rules(
            state, accounts, agent_id, recipients, effect, computer, labels,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn save_email_rules(
        &self,
        state: &ModuleState,
        accounts: Vec<ReviewedAccount>,
        agent_id: String,
        recipients: Recipients,
        effect: RuleEffect,
        computer: String,
        labels: std::collections::BTreeMap<String, String>,
    ) -> Result<Value, ErrorBody> {
        let credentials = Arc::clone(state.runtime.credential_source());
        // Re-read after the presence check, which can wait for the person.
        let sign_ins = self
            .store_work(state.store(), move |_| {
                credentials.email_sign_ins().map_err(vault_failure)
            })
            .await?;
        let place = match effect {
            RuleEffect::Deny => crate::fleet_guard::writing::place_for_denies(state),
            RuleEffect::Allow => None,
        };
        let now = state.runtime.fleet_guard.now_ms();
        self.write(state.store(), Method::AddRule, move |store, actor| {
            let saved = store
                .add_email_rules(
                    OPERATOR_OWNER,
                    &accounts,
                    &sign_ins,
                    &agent_id,
                    &recipients,
                    effect,
                    actor,
                    place,
                )
                .map_err(|error| store_failure(&error))?
                .map_err(save_failure)?;
            let label = labels.get(&agent_id).map(String::as_str);
            let mut rows: Vec<_> = saved
                .rules
                .iter()
                .map(|rule| crate::permissions::email_rule_row(rule, &computer, label))
                .collect();
            if !saved.shared_rows.is_empty() {
                let shared = core_permissions::list_shared_denies(store, None, None, now)
                    .map_err(|error| store_failure(&error))?;
                rows.extend(
                    shared
                        .iter()
                        .filter(|row| saved.shared_rows.contains(&row.id()))
                        .map(|row| row.to_wire(label)),
                );
            }
            Ok(json!({"rules": rows}))
        })
        .await
    }
}

pub(super) fn vault_failure(error: plexus_core::credentials::CredentialError) -> ErrorBody {
    store_failure(&format_args!("could not read scoped sign-ins: {error:?}"))
}
