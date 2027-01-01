use plexus_mail::{
    look,
    store::{BatchRequest, BatchResult, PreviousDisposition, PreviousSettlement, State, Status},
};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_protocol::{call_mode::CallMode, Frame, FrameType, Principal};

use crate::{routes::RouteBinding, ModuleError, ModuleState};

use super::{registry, tool::ToolError, Binding, Refusal, Service};

pub(crate) const ADDRESSES: &str = "mail.source_addresses";
pub(crate) const STATE: &str = "mail.source_state";
pub(crate) const WATCH: &str = "mail.source_state_watch";
pub(crate) const GAP: &str = "mail.gap_seen";
const BATCH: &str = "mail.next_batch";

pub(crate) fn is_method(method: &str) -> bool {
    matches!(method, ADDRESSES | STATE | WATCH | GAP | BATCH)
}

pub(crate) fn watch_method(method: &str) -> bool {
    method == WATCH
}

pub(crate) fn operation() -> impl Iterator<Item = subc_protocol::manifest::ManagementOperation> {
    use subc_protocol::manifest::{
        ManagementOperation,
        ManagementOperationKind::{Mutate, Query},
    };
    [
        (ADDRESSES, Query),
        (STATE, Query),
        (WATCH, Query),
        (GAP, Mutate),
        (BATCH, Mutate),
    ]
    .into_iter()
    .map(|(name, kind)| ManagementOperation {
        name: name.into(),
        kind,
        description: None,
    })
}

/// What a person's own phone may call for its Mail page: reading, and putting a
/// read warning away. A phone without the proof of a production build isn't
/// let in, because the list names the person's mailboxes.
pub(crate) fn phone_serves(binding: &RouteBinding, method: Option<&str>) -> bool {
    crate::plugin_access::phone_has_production_proof(binding)
        && matches!(method, Some(ADDRESSES | STATE | WATCH | GAP))
}

pub(crate) fn admitted(method: &str, binding: &RouteBinding) -> bool {
    if binding.phone_route {
        return phone_serves(binding, Some(method));
    }
    if !binding.mail_management
        || binding.mode != CallMode::Classic
        || binding.scope.is_some()
        || binding.federated_caller.is_some()
    {
        return false;
    }
    match &binding.principal {
        Principal::Direct => {
            binding.connections_app && matches!(method, ADDRESSES | STATE | WATCH | GAP)
        }
        Principal::Reserved { module_id } => matches!(
            (module_id.as_str(), method),
            (registry::OWNER, ADDRESSES) | ("basal", BATCH)
        ),
        _ => false,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    method: String,
    params: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StateParams {
    assignment_id: String,
    revision: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GapParams {
    assignment_id: String,
    expected_revision: String,
    gap_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchParams {
    assignment_id: String,
    revision: String,
    #[serde(deserialize_with = "nullable_position")]
    accepted_position: Option<String>,
    discard_batch_ref: Option<String>,
    settle_previous: Option<Settlement>,
}

fn nullable_position<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<Option<String>, D::Error> {
    Option::deserialize(input)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settlement {
    revision: String,
    position: String,
    batch_ref: String,
    disposition: Disposition,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Disposition {
    Accepted,
    Discard,
}

pub(super) fn reference(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && s.bytes().all(|b| b.is_ascii_graphic())
}

fn request<T: DeserializeOwned>(input: Value) -> Result<T, Value> {
    serde_json::from_value(input)
        .map_err(|_| error("invalid_request", "The mail request is not valid."))
}

pub(crate) fn watch_request(input: Value) -> bool {
    request::<Envelope>(input)
        .is_ok_and(|envelope| envelope.method == WATCH && request::<Empty>(envelope.params).is_ok())
}

pub(crate) fn error(code: &str, message: &str) -> Value {
    json!({"code":code,"message":message,"transmission":"not_sent"})
}

pub(crate) fn unadmitted() -> Value {
    error(
        "caller_forbidden",
        "This caller cannot use this mail operation.",
    )
}

pub(crate) async fn operation_reply(
    writer: &tokio::sync::mpsc::Sender<Frame>,
    frame: &Frame,
    result: Result<Value, Value>,
) -> Result<(), ModuleError> {
    let body = match result {
        Ok(body) => json!({"result":body}),
        Err(body) => json!({"error":body}),
    };
    crate::connections_app::write_frame_body(writer, frame, FrameType::Response, &body).await
}

pub(crate) fn serve(
    state: &ModuleState,
    binding: &RouteBinding,
    input: Value,
) -> Result<Value, Value> {
    let envelope: Envelope = request(input)?;
    if !admitted(&envelope.method, binding) {
        return Err(unadmitted());
    }
    let mail = state
        .runtime
        .mail
        .as_ref()
        .ok_or_else(|| error("mail_closed", "Assigned Gmail is not available."))?;
    mail.operation(envelope)
}

impl Service {
    fn operation(&self, envelope: Envelope) -> Result<Value, Value> {
        match envelope.method.as_str() {
            ADDRESSES => {
                request::<Empty>(envelope.params)?;
                self.addresses()
                    .map_err(|refusal| ToolError::from(refusal).body(false))
            }
            STATE => {
                let params: StateParams = request(envelope.params)?;
                check_assignment(&params.assignment_id, &params.revision)?;
                self.state(&params)
            }
            GAP => {
                let params: GapParams = request(envelope.params)?;
                check_assignment(&params.assignment_id, &params.expected_revision)?;
                if !reference(&params.gap_id) {
                    return Err(changed());
                }
                self.gap_seen(&params)
            }
            BATCH => {
                let params: BatchParams = request(envelope.params)?;
                check_assignment(&params.assignment_id, &params.revision)?;
                if !params.accepted_position.as_deref().is_none_or(reference)
                    || !params.discard_batch_ref.as_deref().is_none_or(reference)
                    || params.settle_previous.as_ref().is_some_and(|s| {
                        params.accepted_position.is_some()
                            || params.discard_batch_ref.is_some()
                            || !registry::counter(&s.revision)
                            || !reference(&s.position)
                            || !reference(&s.batch_ref)
                    })
                {
                    return Err(error(
                        "invalid_request",
                        "The mail batch request is not valid.",
                    ));
                }
                self.next_batch(&params)
            }
            _ => Err(unadmitted()),
        }
    }

    fn addresses(&self) -> Result<Value, Refusal> {
        if !self.offers_gmail {
            return self.addresses_not_yet();
        }
        if !self.plugin_present()? {
            return Ok(json!({"source":"gmail","addresses":[]}));
        }
        let store = self.read_store()?;
        let rows = self.sign_ins()?;
        let bound = self.bound_account(&rows)?;
        let mut ids = std::collections::BTreeMap::new();
        for sign_in in rows {
            let Some(account) = sign_in.account() else {
                continue;
            };
            let address_id = store
                .address_id(&account.account_id)
                .map_err(|_| Refusal::Temporary)?;
            ids.entry(address_id)
                .or_insert((account.address, bound.as_ref() == Some(&account.account_id)));
        }
        let mut addresses: Vec<_> = ids.into_iter().map(|(id, (address, usable))| {
            let mut row = json!({"address_id":id,"address":address,"account_name":address,"can_assign":usable});
            if !usable { row["reason"] = json!("not_readable"); }
            row
        }).collect();
        addresses.sort_by(|a, b| a["address"].as_str().cmp(&b["address"].as_str()));
        Ok(json!({"source":"gmail","addresses":addresses}))
    }

    /// Without a mail store there's no address id to keep. Nobody can choose
    /// such a row, so one that only stays the same is enough.
    fn addresses_not_yet(&self) -> Result<Value, Refusal> {
        let mut rows = std::collections::BTreeMap::new();
        if self.plugin_installed()? {
            for sign_in in self.sign_ins()? {
                if let Some(account) = sign_in.account() {
                    let id = format!(
                        "not-yet-{:x}",
                        Sha256::digest(account.account_id.as_bytes())
                    );
                    rows.entry((account.address.clone(), id.clone()))
                        .or_insert_with(|| {
                            json!({"address_id":id,"address":account.address,
                            "account_name":account.address,"can_assign":false,"reason":"not_yet"})
                        });
                }
            }
        }
        // Also without a row: the app would otherwise send a person whose
        // Google account is in Apple Mail to a sign-in that leads nowhere yet.
        Ok(json!({"source":"gmail","not_yet":true,
            "addresses":rows.into_values().collect::<Vec<_>>()}))
    }

    fn state(&self, params: &StateParams) -> Result<Value, Value> {
        let mut output = json!({"assignment_id":params.assignment_id,"revision":params.revision,
            "last_checked_ms":null,"next_check_ms":null,"state":{"code":"unknown"}});
        let (binding, generation) = match self.locate(&params.assignment_id, &params.revision, None)
        {
            Ok(found) => found,
            Err(Refusal::Temporary) => return Ok(output),
            Err(refusal) => return Err(ToolError::from(refusal).body(false)),
        };
        let proof = match self.fresh(&binding, generation, false) {
            Ok(proof) => proof,
            Err(Refusal::Temporary) => return Ok(output),
            Err(refusal) => return Err(ToolError::from(refusal).body(false)),
        };
        let store = self
            .read_store()
            .map_err(|why| ToolError::from(why).body(false))?;
        let status = binding
            .account
            .as_deref()
            .and_then(|account| store.status(account).ok().flatten());
        output["last_checked_ms"] = json!(store
            .last_checked(&params.assignment_id, &params.revision)
            .map_err(|_| ToolError::Source.body(false))?);
        if let Some(status) = &status {
            output["next_check_ms"] = json!(status.next_look_ms);
        }
        output["state"] = match proof.residence {
            registry::Residence::Here => self.binding_state(&binding, status.as_ref()),
            registry::Residence::Elsewhere => json!({"code":"fonso_elsewhere"}),
            registry::Residence::Wait => json!({"code":"unknown"}),
        };
        if let Some(gap) = store
            .gap(&params.assignment_id, &params.revision)
            .map_err(|_| ToolError::Source.body(false))?
        {
            output["gap"] = json!({"assignment_id":params.assignment_id,"revision":params.revision,
                "gap_id":gap.id,"from_ms":gap.from_ms,"to_ms":gap.until_ms});
        }
        Ok(output)
    }

    fn gap_seen(&self, params: &GapParams) -> Result<Value, Value> {
        let (binding, generation) = self
            .locate(&params.assignment_id, &params.expected_revision, None)
            .map_err(gap_refusal)?;
        self.fresh(&binding, generation, false)
            .map_err(gap_refusal)?;
        let store = self.read_store().map_err(gap_refusal)?;
        if store
            .gap_seen(
                &params.assignment_id,
                &params.expected_revision,
                &params.gap_id,
            )
            .map_err(|_| ToolError::Source.body(false))?
        {
            self.signal();
            Ok(json!({"acknowledged":true}))
        } else {
            Err(changed())
        }
    }

    fn binding_state(&self, binding: &Binding, status: Option<&Status>) -> Value {
        if !binding.active {
            return json!({"code":match binding.state_code.as_str() {
                "pending" => "pending", "fonso_elsewhere" => "fonso_elsewhere", _ => "unknown",
            }});
        }
        let Some(account) = binding.account.as_ref() else {
            return json!({"code":"mail_closed"});
        };
        if !binding.signed_in || status.is_some_and(|status| status.state == State::SignInNeeded) {
            let mut state = json!({"code":"sign_in_needed"});
            if let Some(credential_id) = self.sign_ins().ok().and_then(|rows| {
                rows.into_iter()
                    .find(|row| row.account_id.as_ref() == Some(account))?
                    .credential_id
            }) {
                state["credential_id"] = json!(credential_id);
            }
            return state;
        }
        status.map_or_else(|| json!({"code":"starting"}), status_state)
    }

    fn next_batch(&self, params: &BatchParams) -> Result<Value, Value> {
        let (binding, generation) = match self.locate(&params.assignment_id, &params.revision, None)
        {
            Ok(found) => found,
            Err(refusal) => return batch_refusal(refusal, false),
        };
        let before = match self.fresh(&binding, generation, binding.active) {
            Ok(proof) => proof,
            Err(refusal) => return batch_refusal(refusal, false),
        };
        if !binding.active || !binding.signed_in || binding.account.is_none() {
            return Ok(not_now(self.binding_state(&binding, None)));
        }
        let store = match self.read_store() {
            Ok(store) => store,
            Err(refusal) => return batch_refusal(refusal, false),
        };
        let mut client = self.client(&params.assignment_id, false);
        let verify = || match self.fresh(&binding, generation, true) {
            Ok(after) if after == before => Ok(()),
            Ok(_) => Err(Refusal::Temporary),
            Err(refusal) => Err(refusal),
        };
        let mut verified = None;
        let result = look::next_batch_verified(
            &store,
            &mut client,
            &self.clock,
            BatchRequest {
                assignment_id: &params.assignment_id,
                revision: &params.revision,
                accepted_position: params.accepted_position.as_deref(),
                discard_batch_ref: params.discard_batch_ref.as_deref(),
                settle_previous: params
                    .settle_previous
                    .as_ref()
                    .map(|settle| PreviousSettlement {
                        revision: &settle.revision,
                        position: &settle.position,
                        batch_ref: &settle.batch_ref,
                        disposition: match settle.disposition {
                            Disposition::Accepted => PreviousDisposition::Accepted,
                            Disposition::Discard => PreviousDisposition::Discard,
                        },
                    }),
            },
            || {
                let check = verify();
                verified = Some(check);
                check.is_ok()
            },
        );
        if matches!(result, Err(look::Error::AccountGone)) {
            if let Some(account) = binding.account.as_deref() {
                self.account_gone(account, &store);
            }
            return Ok(not_now(json!({"code":"sign_in_needed"})));
        }
        if let Err(refusal) = verified.unwrap_or_else(verify) {
            return batch_refusal(refusal, client.contacted);
        }
        Ok(match result {
            Ok(BatchResult::Batch(batch)) => json!({"outcome":"batch","position":batch.position,
                "batch_ref":batch.batch_ref,"count":batch.count,"checked_at_ms":batch.checked_at_ms}),
            Ok(BatchResult::Nothing { position, more }) => {
                json!({"outcome":"nothing","position":position,"more":more})
            }
            Ok(BatchResult::BatchChanged {
                revision,
                position,
                batch_ref,
            }) => {
                let mut value = json!({"outcome":"not_now","state":{"code":"batch_changed"},
                    "position":position,"batch_ref":batch_ref});
                if revision != params.revision {
                    value["state"]["revision"] = json!(revision);
                }
                value
            }
            Ok(BatchResult::PositionReset) => {
                self.signal();
                not_now(json!({"code":"position_reset"}))
            }
            Ok(BatchResult::SettlementRefused) => {
                return Err(error(
                    "settlement_refused",
                    "The previous mail batch could not be settled.",
                ))
            }
            Err(error) => not_now(match error {
                look::Error::ClockWrong => json!({"code":"clock_wrong"}),
                look::Error::LimitReached { retry_at_ms } => {
                    json!({"code":"limit_reached","retry_at_ms":retry_at_ms})
                }
                look::Error::PermissionMissing => permission_missing(),
                look::Error::SignInNeeded => json!({"code":"sign_in_needed"}),
                _ => json!({"code":"unknown"}),
            }),
        })
    }
}

fn status_state(status: &Status) -> Value {
    match status.state {
        State::Starting => json!({"code":"starting"}),
        State::Ready => json!({"code":"ok"}),
        State::ClockWrong => json!({"code":"clock_wrong"}),
        State::LimitReached => json!({"code":"limit_reached","retry_at_ms":status.next_look_ms}),
        State::PermissionMissing => permission_missing(),
        State::TemporaryFailure | State::SignInNeeded => json!({"code":"unknown"}),
    }
}

fn permission_missing() -> Value {
    json!({"code":"permission_missing","permission":"gmail_tools_off"})
}

fn check_assignment(id: &str, revision: &str) -> Result<(), Value> {
    if reference(id) && registry::counter(revision) {
        Ok(())
    } else {
        Err(error("invalid_request", "The mail request is not valid."))
    }
}

fn changed() -> Value {
    error(
        "changed_since_review",
        "The assignment or its gap changed. Read the current source state.",
    )
}

fn gap_refusal(refusal: Refusal) -> Value {
    if matches!(refusal, Refusal::Assignment) {
        changed()
    } else {
        ToolError::from(refusal).body(false)
    }
}

fn not_now(state: Value) -> Value {
    json!({"outcome":"not_now","state":state})
}

fn batch_refusal(refusal: Refusal, sent: bool) -> Result<Value, Value> {
    match refusal {
        Refusal::Assignment => Err(ToolError::Assignment.body(sent)),
        Refusal::Temporary => Ok(not_now(json!({"code":"unknown"}))),
        Refusal::Closed => Ok(not_now(json!({"code":"mail_closed"}))),
        Refusal::Elsewhere => Ok(not_now(json!({"code":"fonso_elsewhere"}))),
        Refusal::SignIn => Ok(not_now(json!({"code":"sign_in_needed"}))),
    }
}
