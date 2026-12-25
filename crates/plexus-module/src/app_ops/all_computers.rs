//! "Always allow" from a page of an app, for all of the person's computers.
//!
//! `rules.prepare` draws up what the person can sign and stores nothing. `rules.add` with
//! `container_b64url` takes it back signed: the signature is the person's yes, so nothing is
//! asked a second time.

use super::email::{save_failure, vault_failure, CheckedEmail};
use super::*;
use crate::fleet_guard::writing;
use crate::plugin_access::{
    decode_container, grant_refusal, prepared_reply, stays_here_reply, Signing, CONTAINER,
};
use plexus_core::fleet_guard::{prepare_always_allow, PageNames, Preparation};
use plexus_core::storage::fleet_guard::{PageAllow, PageAllowRefused, PageChoice};

fn wrong_field(field: &str, reason: &str) -> ErrorBody {
    invalid(&format!("{reason}: {field}")).with_detail(json!({"field":field, "reason":reason}))
}

/// Take the signed permission out of the parameters of `rules.add`, which are then those of a
/// call without one.
pub(super) fn take_container(
    state: &ModuleState,
    params: &mut Value,
) -> Result<Option<Vec<u8>>, ErrorBody> {
    let allows = params["effect"] == "allow";
    let Some(container) = params
        .as_object_mut()
        .and_then(|fields| fields.remove(CONTAINER))
    else {
        return Ok(None);
    };
    // Nobody signs a "Don't allow" here.
    if !state.runtime.fleet_guard.writes() || !allows {
        return Err(wrong_field(CONTAINER, "unknown_field"));
    }
    let text = container
        .as_str()
        .filter(|text| !text.is_empty())
        .ok_or_else(|| wrong_field(CONTAINER, "string_required"))?;
    decode_container(text)
        .map(Some)
        .ok_or_else(|| wrong_field(CONTAINER, "base64url_required"))
}

/// The rule as a permission for one tool. `None` for every other rule: those for any Fonso, for
/// all tools of a service and for single destinations count on one computer only.
pub(super) fn tool_allow(checked: &CheckedRule) -> Option<PageAllow> {
    let rule = &checked.rule;
    match (&rule.holder, &rule.target) {
        (RuleHolder::Agent(agent_id), RuleTarget::Action) if rule.action != "*" => {
            Some(PageAllow {
                agent_id: agent_id.clone(),
                what: PageChoice::Tool {
                    connection: checked.connection.clone(),
                    name: rule.action.clone(),
                },
            })
        }
        _ => None,
    }
}

fn email_allow(checked: CheckedEmail) -> PageAllow {
    PageAllow {
        agent_id: checked.agent_id,
        what: PageChoice::Email {
            accounts: checked.accounts,
            to: checked.recipients,
        },
    }
}

fn refusal(refused: PageAllowRefused) -> ErrorBody {
    let refused = match refused {
        PageAllowRefused::StoppedByDeny(deny) => return stopped_by_deny(&deny),
        PageAllowRefused::Destructive => return destructive_tool_allow_forbidden(),
        PageAllowRefused::Email(error) => return save_failure(error),
        PageAllowRefused::Record(refused) => refused,
    };
    let Some((code, message, retryable)) = grant_refusal(refused) else {
        return wrong_field(CONTAINER, "not_this_permission");
    };
    let refused = ErrorBody::new(code, message);
    if retryable {
        refused.with_detail(json!({"retryable":true}))
    } else {
        refused
    }
}

impl Request {
    /// Draw up an "Always allow" for the person to sign. An app calls this about once for each
    /// field that the person fills in.
    pub(super) async fn prepare_rule(
        &self,
        state: &ModuleState,
        params: Value,
    ) -> Result<Value, ErrorBody> {
        if params["effect"] != "allow" {
            return Err(wrong_field("effect", "allow_required"));
        }
        let allow = if params.get("email").is_some() {
            Some(email_allow(self.check_email_rule(state, params).await?))
        } else {
            tool_allow(&self.check_rule(state, decode(params)?).await?)
        };
        let drawn = match allow {
            Some(allow) => self.draw_up(state, allow).await?,
            None => None,
        };
        Ok(drawn.unwrap_or_else(|| {
            let reason = if state.runtime.fleet_guard.has_other_computers() {
                "stays_here"
            } else {
                "this_computer_only"
            };
            json!({"result": {"records": [], "reason": reason}})
        }))
    }

    /// `None` when this permission can only count on this computer.
    async fn draw_up(
        &self,
        state: &ModuleState,
        allow: PageAllow,
    ) -> Result<Option<Value>, ErrorBody> {
        let Some(place) = writing::place(state) else {
            return Ok(None);
        };
        let agent_id = allow.agent_id.clone();
        let to_sign = self
            .store_work(state.store(), move |store| {
                store
                    .page_allow_to_sign(&allow)
                    .map_err(|error| store_failure(&error))
            })
            .await?;
        let Some(to_sign) = to_sign else {
            return Ok(None);
        };
        let (name, computers) = tokio::join!(
            operator_confirmation::fleet_label(state, &agent_id),
            writing::computer_names(state, &place.computers),
        );
        let shared = &state.runtime.fleet_guard;
        let prepared = crate::blocking_section(|| {
            prepare_always_allow(
                state.store(),
                &place,
                &to_sign,
                &PageNames {
                    agent_id: &agent_id,
                    agent: name.as_deref(),
                    computers: &computers,
                },
                shared.now_ms(),
                &mut || shared.new_record_id(),
            )
        })
        .map_err(|error| store_failure(&error))?;
        let prepared = match prepared {
            Preparation::Ready(prepared) => prepared,
            Preparation::StaysHere(from_ms) => return Ok(Some(stays_here_reply(from_ms))),
            Preparation::Unavailable => return Ok(None),
        };
        let names: BTreeMap<_, _> = name
            .into_iter()
            .map(|name| (agent_id.clone(), name))
            .collect();
        // The person verifies that it's them for every "Always allow" on a page, whatever
        // they chose for everyday permissions.
        Ok(Some(prepared_reply(
            state,
            prepared,
            Signing::Check,
            json!(names),
            json!(to_sign.subject_names),
        )))
    }

    /// Save what the person signed, if it is exactly `allow`. It gives the ids of the rows on
    /// the pages, and whether some of it is new.
    pub(super) async fn take_signed(
        &self,
        state: &Arc<ModuleState>,
        container: Vec<u8>,
        allow: Option<PageAllow>,
    ) -> Result<(Vec<String>, bool), ErrorBody> {
        // Such a rule is never signed, so this container is about something else.
        let Some(allow) = allow else {
            return Err(wrong_field(CONTAINER, "not_this_permission"));
        };
        let sign_ins = match &allow.what {
            PageChoice::Tool { .. } => Vec::new(),
            PageChoice::Email { .. } => {
                let credentials = Arc::clone(state.runtime.credential_source());
                self.store_work(state.store(), move |_| {
                    credentials.email_sign_ins().map_err(vault_failure)
                })
                .await?
            }
        };
        let module = Arc::clone(state);
        self.write(state.store(), Method::AddRule, move |_, actor| {
            writing::take_page_allow(&module, &container, &allow, &sign_ins, actor)
                .map_err(|error| store_failure(&error))?
                .map_err(refusal)
        })
        .await
    }

    pub(super) async fn add_signed_email(
        &self,
        state: &Arc<ModuleState>,
        checked: CheckedEmail,
        container: Vec<u8>,
    ) -> Result<Value, ErrorBody> {
        let agent_id = checked.agent_id.clone();
        let allow = email_allow(checked);
        let (ids, _) = self.take_signed(state, container, Some(allow)).await?;
        let name = operator_confirmation::fleet_label(state, &agent_id).await;
        let now = state.runtime.fleet_guard.now_ms();
        self.store_work(state.store(), move |store| {
            let listed = core_permissions::list_shared_email(store, Some(&agent_id), now)
                .map_err(|error| store_failure(&error))?;
            let rows: Vec<_> = ids
                .iter()
                .filter_map(|id| listed.iter().find(|row| row.id() == *id))
                .map(|row| row.to_wire(name.as_deref()))
                .collect();
            Ok(json!({"rules": rows}))
        })
        .await
    }
}
