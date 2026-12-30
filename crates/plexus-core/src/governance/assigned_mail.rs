//! Read-only calls for a Gmail assignment. No ordinary caller can acquire this authority.

use super::*;
use crate::credentials::ConnectionCredentialBinding;
use crate::transport::DispatchConsent;

pub(crate) const GMAIL_PACKAGE: &str = "@cortexkit/plugin-google-gmail";
pub(crate) const GMAIL_ENDPOINT: &str = "https://gmailmcp.googleapis.com/mcp/v1";
pub(crate) const AUTHORITY_MAIL: &str = "mail";

#[derive(Clone, Copy)]
pub enum MailAction {
    SearchThreads,
    GetThread,
    GetMessage,
}

impl MailAction {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::SearchThreads => "search_threads",
            Self::GetThread => "get_thread",
            Self::GetMessage => "get_message",
        }
    }

    fn result_count(self, reply: &Value) -> Option<i64> {
        let messages = |thread: &Value| {
            thread
                .get("messages")
                .and_then(Value::as_array)
                .map_or(0, Vec::len)
        };
        let count = match self {
            Self::SearchThreads => reply
                .get("threads")
                .and_then(Value::as_array)
                .map_or(0, |threads| threads.iter().map(messages).sum()),
            Self::GetThread => messages(reply),
            Self::GetMessage => usize::from(reply.get("id").is_some_and(Value::is_string)),
        };
        i64::try_from(count).ok()
    }
}

pub struct AssignedMailCall<'a> {
    pub assignment_id: &'a str,
    pub account_id: &'a str,
    pub action: MailAction,
    pub arguments: Value,
}

pub struct AssignedMailReply {
    pub body: Value,
    pub http_date: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AssignedMailRefusal {
    Quota,
    Temporary,
    PermissionMissing,
    SignInNeeded,
    AccountGone,
    NotFound,
    Unreadable,
}

impl AssignedMailRefusal {
    pub fn code(self) -> &'static str {
        match self {
            Self::Quota => "limit_reached",
            Self::Temporary => "temporary",
            Self::PermissionMissing => "permission_missing",
            Self::SignInNeeded => "sign_in_needed",
            Self::AccountGone => "account_mismatch",
            Self::NotFound => "not_found",
            Self::Unreadable => "unreadable",
        }
    }
}

use crate::storage::assigned_mail::Pins;
use AssignedMailRefusal::{AccountGone, PermissionMissing, SignInNeeded, Temporary};

// Read calls have no approval to consume or uncertain write to reconcile. The
// reservation stays in memory so the database, its journal and backups never
// receive an argument, a digest of it, or a reply.
struct MailReservation<'a> {
    call: AssignedMailCall<'a>,
    pins: Pins,
}

impl<C, T> GovernanceEngine<C, T>
where
    C: CredentialSource + ?Sized,
    T: Transport + ?Sized,
{
    /// The caller has already checked the live assignment. Only this entry
    /// point can construct a reservation under the assigned-mail authority.
    pub fn call_assigned_mail(
        &self,
        call: AssignedMailCall<'_>,
    ) -> Result<AssignedMailReply, AssignedMailRefusal> {
        let mut audit = mail_audit(&call);
        let action = call.action;
        let reservation = match self.authorize_assigned_mail(call) {
            Ok(reservation) => reservation,
            Err(error) => return self.refuse_assigned_mail(audit, error),
        };
        let connection = &reservation.pins.connection;
        audit.connection_id = Some(connection.connection_id.clone());
        audit.app_key = Some(connection.app_key.clone());
        let credential = match self.mail_credential(connection) {
            Ok(credential) => credential,
            Err(error) => return self.refuse_assigned_mail(audit, error),
        };
        let (call, pins) = match self.claim_assigned_mail(reservation, &credential, &audit) {
            Ok(claimed) => claimed,
            Err(error) => return self.refuse_assigned_mail(audit, error),
        };
        let account_id = call.account_id;
        let mut before_send_error = None;
        let reply = self.transport.dispatch_assigned_mail(
            TransportRequest {
                request_id: audit.request_id.clone().unwrap_or_default(),
                connection_id: pins.connection.connection_id.clone(),
                action: action.name().into(),
                args: call.arguments,
                input_schema: Some(Arc::new(pins.action.schema.clone())),
                credential_fingerprint: String::new(),
                consent: DispatchConsent::None,
                vendor_approval: Default::default(),
            },
            &credential,
            &mut || {
                before_send_error = self
                    .check_assigned_mail_pins(action, &pins, &credential, account_id, None)
                    .err();
                before_send_error.is_none()
            },
        );
        if before_send_error.is_none() && matches!(reply, Err(SignInNeeded)) {
            // Google refused this credential, not one of our own checks. The
            // vault renews it or asks the person only when it hears of that.
            if let Ok(id) = self.mail_credential_id(&pins.connection) {
                ConnectionCredentialBinding::Reference(id)
                    .report_auth_failure(self.credential_source.as_ref(), &credential);
            }
        }
        let reply = before_send_error.map_or(reply, Err);
        audit.gate = Some("dispatch".into());
        audit.decision = "dispatch".into();
        audit.reason_code = reply
            .as_ref()
            .map_or_else(|error| error.code(), |_| "completed")
            .into();
        audit.outcome = Some(
            match (&reply, before_send_error) {
                (Ok(_), _) => "completed",
                (_, Some(_)) => "not_sent",
                _ => "failed",
            }
            .into(),
        );
        let count = reply
            .as_ref()
            .ok()
            .and_then(|reply| action.result_count(&reply.body));
        self.store
            .audit_assigned_mail(&audit, count)
            .map_err(|_| Temporary)?;
        reply
    }

    /// Return the identity of the installed plugin's bound sign-in, never an
    /// account from another connection. An operator check still pins this id
    /// against each credential that is used when sending.
    pub fn assigned_mail_check_account(&self) -> Result<String, AssignedMailRefusal> {
        let connection = self
            .store
            .assigned_mail_connection()
            .map_err(|_| Temporary)?
            .ok_or(SignInNeeded)?;
        let id = self.mail_credential_id(&connection)?;
        self.credential_source
            .email_sign_ins()
            .map_err(mail_credential_error)?
            .into_iter()
            .find(|row| row.credential_id.as_deref() == Some(id.as_str()))
            .and_then(|row| row.account_id)
            .ok_or(SignInNeeded)
    }

    fn authorize_assigned_mail<'a>(
        &self,
        call: AssignedMailCall<'a>,
    ) -> Result<MailReservation<'a>, AssignedMailRefusal> {
        if call.assignment_id.is_empty()
            || call.account_id.is_empty()
            || !call.arguments.is_object()
        {
            return Err(PermissionMissing);
        }
        let pins = self
            .store
            .check_assigned_mail(call.action, &*self.now_ms, None, None, true)?;
        self.assigned_mail_fences(&pins)?;
        if undeclared_argument(&pins.action.schema, &call.arguments).is_some() {
            return Err(PermissionMissing);
        }
        Ok(MailReservation { call, pins })
    }

    fn claim_assigned_mail<'a>(
        &self,
        reservation: MailReservation<'a>,
        credential: &ResolvedCredential,
        audit: &AuditRecord,
    ) -> Result<(AssignedMailCall<'a>, Pins), AssignedMailRefusal> {
        let MailReservation { call, pins } = reservation;
        let current = self.check_assigned_mail_pins(
            call.action,
            &pins,
            credential,
            call.account_id,
            Some(audit),
        )?;
        Ok((call, current))
    }

    fn check_assigned_mail_pins(
        &self,
        action: MailAction,
        pins: &Pins,
        credential: &ResolvedCredential,
        account_id: &str,
        decision: Option<&AuditRecord>,
    ) -> Result<Pins, AssignedMailRefusal> {
        self.assigned_mail_fences(pins)?;
        self.store.check_assigned_mail(
            action,
            &*self.now_ms,
            Some(pins),
            decision,
            credential.account_id() == Some(account_id),
        )
    }

    fn assigned_mail_fences(&self, pins: &Pins) -> Result<(), AssignedMailRefusal> {
        let id = &pins.connection.connection_id;
        if self.dispatch_guard_denial(id).is_some()
            || self.store.catalog_plugin_awaiting_recovery(id)
        {
            return Err(Temporary);
        }
        Ok(())
    }

    fn mail_credential_id(
        &self,
        connection: &ConnectionRecord,
    ) -> Result<String, AssignedMailRefusal> {
        match self
            .store
            .connection_credential_binding(&connection.principal, &connection.connection_id)
            .map_err(|_| Temporary)?
        {
            Some(ConnectionCredentialBinding::Reference(id)) => Ok(id),
            None => Err(SignInNeeded),
        }
    }

    fn mail_credential(
        &self,
        connection: &ConnectionRecord,
    ) -> Result<ResolvedCredential, AssignedMailRefusal> {
        let id = self.mail_credential_id(connection)?;
        let credential = self
            .credential_source
            .get_by_id(&id)
            .map_err(mail_credential_error)?;
        if credential.payload().is_empty() {
            return Err(SignInNeeded);
        }
        Ok(credential)
    }

    fn refuse_assigned_mail(
        &self,
        mut row: AuditRecord,
        error: AssignedMailRefusal,
    ) -> Result<AssignedMailReply, AssignedMailRefusal> {
        row.decision = "deny".into();
        row.reason_code = error.code().into();
        row.outcome = Some("not_sent".into());
        self.store
            .audit_assigned_mail(&row, None)
            .map_err(|_| Temporary)?;
        Err(error)
    }
}

fn mail_credential_error(error: CredentialError) -> AssignedMailRefusal {
    match error {
        CredentialError::AuthRequired => SignInNeeded,
        CredentialError::Permanent(crate::credentials::PermanentCredentialError::NotFound) => {
            AccountGone
        }
        _ => Temporary,
    }
}

fn mail_audit(call: &AssignedMailCall<'_>) -> AuditRecord {
    let owner = crate::storage::catalog_plugins::OWNER;
    let mut row = AuditRecord::ceremony(owner, None, None, call.action.name(), "read", None);
    row.actor = AUTHORITY_MAIL.into();
    row.gate = Some(AUTHORITY_MAIL.into());
    row.reason_code = "assigned_mail".into();
    row.request_id = Some(crate::storage::new_id("req"));
    row.args_redaction_summary = (!call.assignment_id.is_empty())
        .then(|| serde_json::json!({"assignment_id": call.assignment_id}).to_string());
    row.outcome = None;
    row
}

#[cfg(test)]
mod tests;
