//! "Always allow" from a page of an app, for all of the person's computers.
//!
//! `rules.prepare` draws up what the person can sign and stores nothing. `rules.add` with
//! `container_b64url` takes it back signed: the signature is the person's yes, so nothing is
//! asked a second time.

use super::*;
use crate::fleet_guard::writing;
use crate::plugin_access::{
    decode_container, grant_refusal, prepared_reply, stays_here_reply, Signing, CONTAINER,
};
use plexus_core::fleet_guard::{prepare_always_allow, PageNames, Preparation};
use plexus_core::storage::fleet_guard::{PageAllow, PageAllowRefused};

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
                connection: checked.connection.clone(),
                tool: rule.action.clone(),
            })
        }
        _ => None,
    }
}

fn refusal(refused: PageAllowRefused) -> ErrorBody {
    let refused = match refused {
        PageAllowRefused::StoppedByDeny(deny) => return stopped_by_deny(&deny, true),
        PageAllowRefused::Destructive => return destructive_tool_allow_forbidden(None, true),
        PageAllowRefused::Record(refused) => refused,
    };
    let Some((code, message, retryable, why)) = grant_refusal(refused) else {
        return wrong_field(CONTAINER, "not_this_permission");
    };
    let refused = ErrorBody::new(code, message);
    let body = if retryable {
        refused.with_detail(json!({"retryable":true}))
    } else {
        refused
    };
    RefusalCause::before_change(why).error(body)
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
        let checked = self.check_rule(state, decode(params)?).await?;
        let drawn = match tool_allow(&checked) {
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
        let changes = self.method.changes_something();
        let to_sign = self
            .store_work(state.store(), move |store| {
                store
                    .page_allow_to_sign(&allow)
                    .map_err(|error| store_read_failure(&error, changes))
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
        .map_err(|error| store_read_failure(&error, changes))?;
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

    /// Save what the person signed, if it is exactly `allow`. It gives the id of its row on the
    /// pages, and whether it is new.
    pub(super) async fn take_signed(
        &self,
        state: &Arc<ModuleState>,
        container: Vec<u8>,
        allow: Option<PageAllow>,
    ) -> Result<(String, bool), ErrorBody> {
        // Such a rule is never signed, so this container is about something else.
        let Some(allow) = allow else {
            return Err(wrong_field(CONTAINER, "not_this_permission"));
        };
        let module = Arc::clone(state);
        self.write(state.store(), Method::AddRule, move |_, actor| {
            writing::take_page_allow(&module, &container, &allow, actor)
                .map_err(|error| store_failure(&error))?
                .map_err(refusal)
        })
        .await
    }
}
